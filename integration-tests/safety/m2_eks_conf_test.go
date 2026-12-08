package safety

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
)

// goLiteral is the Go string literal re's first group matches in the
// product file rel (under the repo root), unquoted.
func goLiteral(t *testing.T, rel, re string) string {
	t.Helper()
	src := readRepoFile(t, strings.Split(rel, "/")...)
	m := regexp.MustCompile(re).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("%s: no match for %s: the product changed; update this test and the kit together", rel, re)
	}
	s, err := strconv.Unquote(m[1])
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return s
}

// m2eAPICut is how many bytes of an error message the API returns: its
// error writer cuts the rest (pkg/api/apihttp/classify.go truncate).
func m2eAPICut(t *testing.T) int {
	t.Helper()
	src := readRepoFile(t, "pkg", "api", "apihttp", "classify.go")
	m := regexp.MustCompile(`func truncate\(message string\) string \{\s*if len\(message\) > (\d+) \{`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("pkg/api/apihttp/classify.go has no truncate cut: update this test")
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// m2eProductRefusals are the product's own refusal messages the kit
// matches, built from the product's source as the product builds them,
// then cut as the API cuts them: a phrase past the cut can never match
// (run m2e-1208a's nitro-recreate-refused failed a right answer on it).
func m2eProductRefusals(t *testing.T) map[string]string {
	t.Helper()
	cut := m2eAPICut(t)
	clip := func(s string) string {
		if len(s) > cut {
			return s[:cut]
		}
		return s
	}
	recreate := fmt.Sprintf(goLiteral(t, "internal/service/ownership_lease_runtimes.go", `return fmt\.Errorf\(("failover\.policy=recreate is not available[^"]*"), chosenRuntime, why\)`),
		"firecracker-nitro", goLiteral(t, "internal/service/ownership_lease_runtimes.go", `case models\.RuntimeFirecrackerNitro:\s*why = ("[^"]*")`))
	notYet := goLiteral(t, "internal/runtime/firecracker/nitro.go", `fmt\.Errorf\(("runtime %q cannot %s yet on this build: %w")`)
	snapshot := fmt.Sprintf(strings.Replace(notYet, "%w", "%s", 1), "firecracker-nitro",
		goLiteral(t, "internal/runtime/firecracker/snapshot_export.go", `errNitroNotYet\(("take a snapshot")\)`),
		goLiteral(t, "pkg/models/types.go", `ErrRuntimeNotImplemented = errors\.New\(("[^"]*")\)`))
	memory := goLiteral(t, "internal/runtime/firecracker/nitro_budget.go", `fmt\.Errorf\(("runtime %q needs memory_mb to be an even number, at least %d; got %d")`)
	return map[string]string{
		"nitro-recreate-refused": clip(recreate),
		"nitro-no-snapshot":      clip(snapshot),
		"nitro-min-memory":       clip(fmt.Sprintf(memory, "firecracker-nitro", 256, 128)),
		"nitro-odd-memory":       clip(fmt.Sprintf(memory, "firecracker-nitro", 256, 513)),
		// Through the toolbox proxy, the guest agent's own words.
		"conf-no-exec": clip(goLiteral(t, "cmd/toolboxd/confidential.go", `errSealed\s*= ("[^"]*")`)),
	}
}

// Every phrase the kit matches in a product refusal is the product's own
// words, and lies inside what the API returns of the message (its first
// 200 bytes): a product wording change, or a phrase past the cut, fails
// here and not in a paid run. Every refused call's phrase is listed.
func TestM2EKSKitPhrasesAreTheProducts(t *testing.T) {
	msgs := m2eProductRefusals(t)
	proof := readRepoFile(t, "integration-tests", "k8s", "m2-eks", "proof.sh")
	seen := map[string]bool{}
	call := regexp.MustCompile(`(?m)^\s*refused (\S+) "[^"]*" .* "([^"]+)"$`)
	for _, m := range call.FindAllStringSubmatch(proof, -1) {
		item, phrase := m[1], m[2]
		seen[item] = true
		msg, ok := msgs[item]
		if !ok {
			t.Errorf("refused %s matches %q, a product message this test does not build: add it", item, phrase)
			continue
		}
		if !strings.Contains(msg, phrase) {
			t.Errorf("refused %s: %q is not in what the API returns of the product's message: %q", item, phrase, msg)
		}
	}
	for _, item := range []string{"nitro-no-snapshot", "nitro-min-memory", "nitro-odd-memory", "conf-no-exec"} {
		if !seen[item] {
			t.Errorf("no refused %s call with a phrase in proof.sh", item)
		}
	}
	// c_recreate_refused's phrases, with its runtime.
	fn := shellFunc(t, "m2-eks/proof.sh", "c_recreate_refused")
	var phrases []string
	for _, m := range regexp.MustCompile(`"\$msg" == \*"(.+?)"\*`).FindAllStringSubmatch(fn, -1) {
		phrases = append(phrases, strings.ReplaceAll(m[1], `\"$rt\"`, `"firecracker-nitro"`))
	}
	if len(phrases) < 2 {
		t.Fatalf("c_recreate_refused matches %q: want the refusal and its reason", phrases)
	}
	for _, p := range phrases {
		if !strings.Contains(msgs["nitro-recreate-refused"], p) {
			t.Errorf("c_recreate_refused matches %q, past the API's cut of the product's message: %q", p, msgs["nitro-recreate-refused"])
		}
	}
	if strings.Contains(msgs["nitro-recreate-refused"], "a Nitro VM's CPUs") {
		t.Log("the API now returns the recreate refusal's reason too")
	}
}

// The recreate refusal as the API returns it, cut, and whole, passes; the
// kit cuts only what it shows.
func TestM2EKSRecreateRefusedAsTheAPIReturnsIt(t *testing.T) {
	cutMsg := m2eProductRefusals(t)["nitro-recreate-refused"]
	full := fmt.Sprintf(goLiteral(t, "internal/service/ownership_lease_runtimes.go", `return fmt\.Errorf\(("failover\.policy=recreate is not available[^"]*"), chosenRuntime, why\)`),
		"firecracker-nitro", goLiteral(t, "internal/service/ownership_lease_runtimes.go", `case models\.RuntimeFirecrackerNitro:\s*why = ("[^"]*")`))
	for name, msg := range map[string]string{"cut by the API": cutMsg, "whole": full} {
		t.Run(name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"error": msg})
			got, out := m2eProof(t, "printf '%s\\n' "+shellQuote(string(body))+` > "$sd/reason.json"
api() { case "$1 $2" in "POST /v1/sandboxes") echo 400; cat "$sd/reason.json" ;; *) echo 200; echo '{}' ;; esac; }
c_recreate_refused nitro firecracker-nitro`)
			if !strings.Contains(got, "PASS nitro-recreate-refused a failover.policy=recreate create refused with 400: "+msg[:120]) {
				t.Errorf("results %q\n%s", got, out)
			}
		})
	}
}

// Every command a dry run skips is remote, or a local tool the preflight
// builds and tries, or local work a test runs for real offline: the x
// calls (dry runs print them), and every function whose dry branch returns
// early. A new one fails here until it says which; a remote reason is
// only for aws, kubectl, helm and a fetch from the web.
func TestM2EKSDrySkippedLocalCommands(t *testing.T) {
	xCalls := map[string]string{
		"kubectl":          "remote: the cluster",
		"helm":             "remote: the cluster",
		"aws":              "remote: AWS",
		"curl":             "remote: cert-manager's release manifest from GitHub (its SHA-256 is checked after)",
		"cluster.sh":       "test:TestClusterUpWaitsForEveryAPIAddress",
		"spa-pod.sh":       "test:TestSPAPodRunsTheBenchInAJob",
		"m2/leak-check.sh": "test:TestM2LeakCheckIsReadOnly",
		"run_leak_check":   "test:TestLeakCheckFindsManagedMachinesByID",
		"aerolvm":          "preflight:pf_aerolvm",
		"envbox-seal":      "preflight:pf_envbox_seal",
	}
	dryReturns := map[string]string{
		"m2-eks.sh:bench":                "remote: the bench pod; test:TestM2EKSVMBenchReadsALongServerTiming",
		"m2-eks.sh:cost_check":           "preflight:pf_cost",
		"m2-eks.sh:n1_stats":             "preflight:pf_n1_stats",
		"m2-eks.sh:nitro_boot_evidence":  "remote: a node shell and the EC2 console; test:TestM2EKSNitroBootEvidence",
		"m2-eks.sh:nitro_console_by_tag": "remote: the EC2 console",
		"m2-eks.sh:nitro_pool_counters":  "remote: a port-forward to a worker; test:TestM2EKSNitroPoolCounters",
		"m2-eks.sh:pf_credentials":       "remote: the AWS credentials, which a dry run has none of; test:TestM2EKSPreflightRefuses",
		"m2-eks.sh:publish_issuer":       "remote: the cluster's API and S3; test:TestM2EKSIssuerReady",
		"m2-eks.sh:result":               "remote: a dry run gives no verdicts",
		"m2-eks.sh:step_build":           "remote: the image build Job",
		"m2-eks.sh:step_kms_down":        "remote: AWS",
		"m2-eks.sh:step_nitro_n1":        "test:TestM2EKSNitroParkedBar",
		"proof.sh:c_drain":               "remote: the cluster",
		"proof.sh:canary_put":            "remote: S3; test:TestM2EKSConfProof",
		"proof.sh:cli":                   "preflight:pf_aerolvm",
		"proof.sh:conf_proof_steps":      "remote: the cluster and S3; test:TestM2EKSConfProof; test:TestM2EKSConfProofSealsARealBox",
		"proof.sh:first_worker":          "remote: the cluster",
		"proof.sh:kept_counting":         "remote: the cluster",
		"proof.sh:link_works":            "remote: S3; test:TestM2EKSLinkWorks",
		"proof.sh:other_worker":          "remote: the cluster",
		"proof.sh:parked_ids":            "remote: a node shell",
		"proof.sh:pinned_image":          "remote: ECR Public",
		"proof.sh:pod_gone":              "remote: the cluster",
		"proof.sh:presign_put":           "preflight:pf_presign; test:TestM2EKSPresignIsSigV4",
		"proof.sh:seal_env":              "preflight:pf_envbox_seal; test:TestM2EKSConfProofSealsARealBox",
		"proof.sh:worker_in_zone":        "remote: the cluster",
		"proof.sh:zone_of":               "remote: the cluster",
	}
	tests := map[string]bool{}
	files, _ := filepath.Glob("*_test.go")
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, m := range regexp.MustCompile(`(?m)^func (Test\w+)\(`).FindAllStringSubmatch(string(raw), -1) {
			tests[m[1]] = true
		}
	}
	preflight := shellFunc(t, "m2-eks/m2-eks.sh", "local_preflight")
	check := func(what, cover string, remoteOK bool) {
		for _, c := range strings.Split(cover, "; ") {
			switch kind, name, _ := strings.Cut(c, ":"); kind {
			case "remote":
				if !remoteOK {
					t.Errorf("%s: a local command; give a preflight check or a test, not %q", what, c)
				}
			case "preflight":
				if !regexp.MustCompile(`pf_try "[^"]+" ` + name + ` `).MatchString(preflight) {
					t.Errorf("%s: local_preflight runs no %s", what, name)
				}
			case "test":
				if !tests[name] {
					t.Errorf("%s: no test %s in this package", what, name)
				}
			default:
				t.Errorf("%s: %q is not remote:, preflight: or test:", what, c)
			}
		}
	}
	callRE := regexp.MustCompile(`(?:^|[;&|({]|\$\(|\bthen\b|\bdo\b|\belse\b)\s*x\s+(\S+)((?:\s+\S+)*)`)
	got := map[string]bool{}
	for _, f := range []string{"m2-eks/m2-eks.sh", "m2-eks/proof.sh", "m1/m1-lib.sh"} {
		raw, err := os.ReadFile(k8sFile(t, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range callRE.FindAllStringSubmatch(line, -1) {
				cmd := strings.Trim(m[1], `"`)
				if cmd == "env" { // x env VAR=... ["VAR=a b"] [bash] <script>
					for _, a := range regexp.MustCompile(`"[^"]*"|\S+`).FindAllString(m[2], -1) {
						a = strings.Trim(a, `"`)
						if !strings.Contains(a, "=") && a != "bash" {
							cmd = a
							break
						}
					}
				}
				switch {
				case cmd == "$HELM":
					cmd = "helm"
				case cmd == "$@":
					cmd = "run_leak_check"
				case strings.HasSuffix(cmd, "/m2/leak-check.sh"):
					cmd = "m2/leak-check.sh"
				default:
					cmd = filepath.Base(cmd)
				}
				got[cmd] = true
				cover, ok := xCalls[cmd]
				if !ok {
					t.Errorf("%s: x %s is skipped by a dry run and listed nowhere: say how it is covered (%s)", f, cmd, strings.TrimSpace(line))
					continue
				}
				check("x "+cmd, cover, cmd == "aws" || cmd == "kubectl" || cmd == "helm" || cmd == "curl")
			}
		}
	}
	for c := range xCalls {
		if !got[c] {
			t.Errorf("x %s is listed but no longer called: drop it", c)
		}
	}
	var found []string
	for _, f := range []string{"m2-eks.sh", "proof.sh"} {
		raw, err := os.ReadFile(k8sFile(t, "m2-eks", f))
		if err != nil {
			t.Fatal(err)
		}
		fn := ""
		for _, line := range strings.Split(string(raw), "\n") {
			if m := regexp.MustCompile(`^([a-z_0-9]+)\(\) *\{`).FindStringSubmatch(line); m != nil {
				fn = m[1]
			}
			if strings.Contains(line, `"$dry" == 1`) && strings.Contains(line, "return") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				found = append(found, f+":"+fn)
			}
		}
	}
	sort.Strings(found)
	seen := map[string]bool{}
	for _, k := range found {
		if seen[k] {
			continue
		}
		seen[k] = true
		cover, ok := dryReturns[k]
		if !ok {
			t.Errorf("%s returns early in a dry run and is listed nowhere: say how its local work is covered", k)
			continue
		}
		check(k, cover, true)
		if strings.HasPrefix(cover, "remote") && !strings.Contains(cover, "test:") && !strings.Contains(cover, "the cluster") &&
			!strings.Contains(cover, "AWS") && !strings.Contains(cover, "a node shell") && !strings.Contains(cover, "EC2") &&
			!strings.Contains(cover, "ECR") && !strings.Contains(cover, "Job") && !strings.Contains(cover, "verdicts") {
			t.Errorf("%s: %q names nothing remote", k, cover)
		}
	}
	for k := range dryReturns {
		if !seen[k] {
			t.Errorf("%s is listed but no longer returns early in a dry run: drop it", k)
		}
	}
}

// presign_put's link is SigV4 (run m2e-1208a's boto3 default in us-east-1
// was SigV2, whose signature covers a Content-Type the link was made
// without: every PUT of the program, which sends one, would be refused),
// for the run's region, never a fixed one. Where boto3 is installed, a link
// is made offline with throwaway keys and read.
func TestM2EKSPresignIsSigV4(t *testing.T) {
	fn := shellFunc(t, "m2-eks/proof.sh", "presign_link")
	for _, w := range []string{`signature_version="s3v4"`, `s3={"addressing_style": "virtual"}`, `region_name=sys.argv[3]`, `"$REGION"`} {
		if !strings.Contains(fn, w) {
			t.Errorf("presign_link lacks %s:\n%s", w, fn)
		}
	}
	for _, f := range []string{"presign_put", "presign_link", "canary_put", "link_works"} {
		if body := shellFunc(t, "m2-eks/proof.sh", f); strings.Contains(body, "us-east-1") || !strings.Contains(body, "$REGION") && f != "presign_put" {
			t.Errorf("%s names a fixed region, or not the run's:\n%s", f, body)
		}
	}
	py, real := m2eBoto3Python(t)
	if !real {
		t.Skip("no python with boto3 here: the static checks above ran; the offline presign runs where boto3 is (AEROL_PYTHON)")
	}
	got, out := m2eProof(t, "KIT_PY="+shellQuote(py)+`
REGION=eu-west-1
url="$(unset AWS_PROFILE AWS_SESSION_TOKEN
  export AWS_ACCESS_KEY_ID=AKIAM2ETESTKEY000000 AWS_SECRET_ACCESS_KEY=throwaway AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
  presign_link aerol-itest-issuer-m2t m2e/canary-1)"
result INFO url "$url"`)
	for _, w := range []string{"INFO url https://aerol-itest-issuer-m2t.s3.eu-west-1.amazonaws.com/m2e/canary-1?", "X-Amz-Algorithm=AWS4-HMAC-SHA256",
		"%2Feu-west-1%2Fs3%2Faws4_request", "X-Amz-Expires=7200"} {
		if !strings.Contains(got, w) {
			t.Errorf("the link lacks %q: %q\n%s", w, got, out)
		}
	}
}

// link_works sends its PUT as the program will (Python's urllib, a body and
// so a Content-Type) and reads the object back: a link S3 refuses fails in
// seconds. The link is never on a command line.
func TestM2EKSLinkWorks(t *testing.T) {
	needTools(t, "python3")
	for _, tc := range []struct {
		name, mode, readBack string
		ok                   bool
		ev                   string
	}{
		{"a link S3 takes", "ok", "", true, "PUT ok and read back"},
		{"a link S3 refuses", "403", "", false, "PUT refused: urllib.error.HTTPError: HTTP Error 403: Forbidden"},
		{"another object read back", "ok", "someone else's", false, "PUT ok, but the object read back as: someone else's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, out := m2eProof(t, "MODE="+tc.mode+"\nREAD_BACK="+shellQuote(tc.readBack)+`
python3 -I -c 'import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        open(sys.argv[2], "w").write((self.headers.get("Content-Type") or "none") + "\n" + body.decode())
        self.send_response(200 if sys.argv[1] == "ok" else 403); self.end_headers()
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[3], "w").write(str(s.server_address[1]))
s.handle_request()' "$MODE" "$sd/put" "$sd/port" &
srv=$!
for _ in $(seq 1 100); do [[ -s "$sd/port" ]] && break; command sleep 0.05; done
aws() { if [[ -n "$READ_BACK" ]]; then printf '%s' "$READ_BACK"; else tail -n +2 "$sd/put"; fi; }
if link_works "http://127.0.0.1:$(cat "$sd/port")/m2e/canary?X-Amz-Signature=t" bkt m2e/canary; then result INFO link ok; else result INFO link refused; fi
kill "$srv" 2>/dev/null || true; wait "$srv" 2>/dev/null || true
result INFO content-type "$(head -n 1 "$sd/put" 2>/dev/null)"
result INFO evidence "$(cat "$sd/evidence/conf-link.txt")"`)
			want := map[bool]string{true: "INFO link ok", false: "INFO link refused"}[tc.ok]
			if !strings.Contains(got, want) || !strings.Contains(got, "INFO evidence "+tc.ev) {
				t.Errorf("results %q, want %q and evidence %q\n%s", got, want, tc.ev, out)
			}
			if !strings.Contains(got, "INFO content-type application/x-www-form-urlencoded") {
				t.Errorf("the check's PUT did not carry the Content-Type the program's carries: %q", got)
			}
		})
	}
	fn := shellFunc(t, "m2-eks/proof.sh", "link_works")
	if !strings.Contains(fn, `M2E_LINK="$1"`) || strings.Contains(fn, `-c "$1"`) {
		t.Errorf("link_works puts the link somewhere but its environment:\n%s", fn)
	}
}

// issuer_ready waits until servers sign at cluster version 25 or later and
// the JWKS reads the same twice, 35 s apart, for at most 15 minutes, and
// saves the signing answer; publish_issuer waits for it before it copies.
func TestM2EKSIssuerReady(t *testing.T) {
	for _, tc := range []struct {
		name, signing, jwks string
		ok                  bool
		want                string
	}{
		{"ready at once", `{"on":true,"active_fsm_ops_version":25}`, "A\nA", true, "SAY issuer: servers sign at cluster version 25; the JWKS read the same 35 s apart"},
		{"signing turns on later", "{\"on\":false,\"active_fsm_ops_version\":22}\n{\"on\":true,\"active_fsm_ops_version\":24}\n{\"on\":true,\"active_fsm_ops_version\":25}", "A\nA", true, "SAY issuer: servers sign at cluster version 25"},
		{"the key changes once", `{"on":true,"active_fsm_ops_version":26}`, "A\nB\nB", true, "SAY issuer: servers sign at cluster version 26"},
		{"servers never sign", `{"on":false,"active_fsm_ops_version":22}`, "A", false, "SAY issuer: servers do not sign at cluster version 25+ after 15 min (on=false, version 22): not published"},
		{"the JWKS never holds still", `{"on":true,"active_fsm_ops_version":25}`, "A\nB\nC\nD\nE\nF\nG\nH\nI\nJ\nK\nL\nM\nN\nO\nP\nQ\nR\nS\nT\nU\nV\nW\nX\nY\nZ\n1\n2\n3\n4", false, "SAY issuer: the JWKS did not read the same 35 s apart within 15 min: not published"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			mustWrite(t, filepath.Join(sd, "signing"), tc.signing+"\n")
			mustWrite(t, filepath.Join(sd, "jwks"), tc.jwks+"\n")
			mustWrite(t, filepath.Join(sd, "clock"), "1000\n")
			if err := os.MkdirAll(filepath.Join(sd, "evidence"), 0o755); err != nil {
				t.Fatal(err)
			}
			pre := "sd=" + shellQuote(sd) + "\ngw_lport=21430\n" + shellFunc(t, "m1/m1-lib.sh", "masked") + `ev() { masked > "$1"; }
say() { echo "SAY $*"; }
body_of() { sed 1d <<<"$1"; }
# A clock that moves only when the kit sleeps, and each read's answer in turn (the last one again).
sleep() { echo $(( $(cat "$sd/clock") + $1 )) > "$sd/clock"; }
date() { if [[ "$1" == +%s ]]; then cat "$sd/clock"; else command date "$@"; fi; }
next() { local n; n=$(( $(cat "$sd/$1.n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$sd/$1.n"; sed -n "${n}p" "$sd/$1" | grep . || tail -n 1 "$sd/$1"; }
api() { [[ "$1 $2" == "GET /v1/cluster/upgrade/signing" ]] || return 1; echo 200; next signing; }
curl() { [[ "$*" == *"/.well-known/jwks.json" ]] || return 1; next jwks; }`
			out, code := m2eFuncs(t, pre, []string{"issuer_ready"}, `if issuer_ready; then echo READY; else echo NOT-READY; fi`)
			if code != 0 || !strings.Contains(out, tc.want) || strings.Contains(out, "NOT-READY") == tc.ok {
				t.Errorf("exit %d:\n%s\nwant %q (ready %v)", code, out, tc.want, tc.ok)
			}
			if b, _ := os.ReadFile(filepath.Join(sd, "evidence", "issuer-signing.json")); !strings.Contains(string(b), `"active_fsm_ops_version"`) {
				t.Errorf("no signing answer in the evidence: %q", b)
			}
		})
	}
	fn := shellFunc(t, "m2-eks/m2-eks.sh", "publish_issuer")
	if i, j := strings.Index(fn, "issuer_ready || return 1"), strings.Index(fn, "-X PUT"); i < 0 || j < 0 || i > j {
		t.Errorf("publish_issuer copies the documents before issuer_ready:\n%s", fn)
	}
	if !strings.Contains(shellFunc(t, "m2-eks/proof.sh", "conf_proof_steps"), "if publish_issuer; then") {
		t.Error("conf_proof does not publish the issuer again at its start")
	}
}

// conf_proof's sandbox E, sealed by the real envbox-seal (the preflight's)
// to a throwaway env key: the create carries the image by digest, the
// program as its command, the role, and a box that opens to the canary
// and the PUT link, for that image, command, profile and owner. The
// canary is nowhere else.
func TestM2EKSConfProofSealsARealBox(t *testing.T) {
	needTools(t, "jq")
	seal := filepath.Join(m2ePrebuilt(t), "envbox-seal")
	stub := strings.Replace(m2eConfStub, "seal_env() { cat > /dev/null; echo Ym94; }\n", "", 1)
	if stub == m2eConfStub {
		t.Fatal("m2eConfStub has no seal_env stub to drop")
	}
	sealed := `EXEC_CODE=403 EXEC_BODY='{"error":"refused: this confidential sandbox'"'"'s profile is sealed"}'`
	got, out := m2eProof(t, sealed+"\n"+stub+`cp `+shellQuote(seal)+` "$sd/envbox-seal"
"$sd/envbox-seal" -new-key "$sd/test.key" > "$sd/pub"
kms_env() { case "$1" in ENV_PUBLIC_KEY) cat "$sd/pub" ;; *) echo "kms-$1" ;; esac; }
pin_to() { printf '%s\n' "$3" > "$sd/create.json"; echo sb-e; }
eval "orig_$(declare -f canary_put)"
canary_put() { echo "$3" > "$sd/want"; orig_canary_put "$@"; }
conf_proof
jq -r '.confidential.sealed_env' "$sd/create.json" | "$sd/envbox-seal" -open "$sd/test.key" > "$sd/opened.json"
result INFO create "$(cat "$sd/create.json")"
result INFO opened "$(cat "$sd/opened.json")"
result INFO want "$(cat "$sd/want")"`)
	line := func(prefix string) string {
		m := regexp.MustCompile(`(?m)^INFO ` + prefix + ` (.*)$`).FindStringSubmatch(got)
		if m == nil {
			t.Fatalf("no %s line:\n%s\n%s", prefix, got, out)
		}
		return m[1]
	}
	var create struct {
		Runtime      string   `json:"runtime"`
		Image        string   `json:"image"`
		Command      []string `json:"container_command"`
		Confidential struct {
			Profile string `json:"profile"`
		} `json:"confidential"`
		Identity struct {
			RoleTag string `json:"role_tag"`
			Role    string `json:"aws_role_arn"`
		} `json:"identity"`
	}
	if err := json.Unmarshal([]byte(line("create")), &create); err != nil {
		t.Fatal(err)
	}
	var opened struct {
		KeyARN                         string `json:"key_arn"`
		Image, Profile, Owner, Command string
		Env                            map[string]string
	}
	if err := json.Unmarshal([]byte(line("opened")), &opened); err != nil {
		t.Fatalf("the box did not open: %v\n%s", err, out)
	}
	digest := "sha256:" + strings.Repeat("0", 64)
	sum := sha256.Sum256([]byte(opened.Env["M2E_CANARY"]))
	for what, ok := range map[string]bool{
		"runtime firecracker-nitro":       create.Runtime == "firecracker-nitro",
		"the image by digest":             create.Image == "public.ecr.aws/docker/library/python@"+digest,
		"the program as the command":      len(create.Command) == 3 && create.Command[0] == "python3" && create.Command[1] == "-c" && strings.Contains(create.Command[2], "M2E_PUT"),
		"the sealed profile":              create.Confidential.Profile == "sealed",
		"the role":                        create.Identity.RoleTag == "kms" && create.Identity.Role == "kms-ROLE_ARN",
		"the box: the env key":            opened.KeyARN == "kms-ENV_KEY_ARN",
		"the box: the image":              opened.Image == digest,
		"the box: the profile and owner":  opened.Profile == "sealed" && opened.Owner == "o1",
		"the box: the command it carries": opened.Command == confidential.CommandText(create.Command),
		"the box: the PUT link":           opened.Env["M2E_PUT"] == "https://bkt.s3.amazonaws.com/k?X-Amz-Signature=t",
		"the box: the canary":             len(opened.Env["M2E_CANARY"]) == 48 && hex.EncodeToString(sum[:]) == line("want"),
	} {
		if !ok {
			t.Errorf("%s: create %+v, opened %+v", what, create, opened)
		}
	}
	if c := opened.Env["M2E_CANARY"]; c != "" && (strings.Contains(line("create"), c) || strings.Contains(out, c)) {
		t.Error("the canary left this machine other than sealed")
	}
	if !strings.Contains(got, "PASS conf-sealed-env ") {
		t.Errorf("E was not judged: %q", got)
	}
}

// conf_proof hands the canary and the PUT link to jq through its
// environment, never on a command line (ps shows those), and to the CLI
// the same way.
func TestM2EKSConfProofKeepsSecretsOffCommandLines(t *testing.T) {
	fn := shellFunc(t, "m2-eks/proof.sh", "conf_proof_steps")
	ok := regexp.MustCompile(`M2E_[A-Z_]+="\$(canary|put)"|printf '%s' "\$canary"|link_works "\$put"`)
	for i, l := range strings.Split(fn, "\n") {
		if !strings.Contains(l, `"$canary"`) && !strings.Contains(l, `"$put"`) {
			continue
		}
		rest := ok.ReplaceAllString(l, "")
		if strings.Contains(rest, `"$canary"`) || strings.Contains(rest, `"$put"`) {
			t.Errorf("conf_proof line %d passes a secret as an argument: %s", i+1, strings.TrimSpace(l))
		}
	}
	if !strings.Contains(fn, "env.M2E_C") || !strings.Contains(fn, "env.M2E_U") {
		t.Error("jq does not read the canary and the link from its environment")
	}
}

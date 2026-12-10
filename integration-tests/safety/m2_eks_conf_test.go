package safety

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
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
	recreate := fmt.Sprintf(goLiteral(t, "internal/service/ownership_lease_runtimes.go", `(?:return fmt\.Errorf|fmt\.Sprintf)\(("failover\.policy=recreate is not available[^"]*"), chosenRuntime, why\)`),
		"firecracker-nitro", goLiteral(t, "internal/service/ownership_lease_runtimes.go", `case models\.RuntimeFirecrackerNitro:\s*why = ("[^"]*")`))
	notYet := goLiteral(t, "internal/runtime/firecracker/nitro.go", `fmt\.Errorf\(("runtime %q cannot %s yet on this build: %w")`)
	snapshot := fmt.Sprintf(strings.Replace(notYet, "%w", "%s", 1), "firecracker-nitro",
		goLiteral(t, "internal/runtime/firecracker/snapshot_export.go", `errNitroNotYet\(("take a snapshot")\)`),
		goLiteral(t, "pkg/models/types.go", `ErrRuntimeNotImplemented = errors\.New\(("[^"]*")\)`))
	memory := goLiteral(t, "internal/runtime/firecracker/nitro_budget.go", `fmt\.Errorf\(("runtime %q needs memory_mb to be an even number, at least %d; got %d")`)
	return map[string]string{
		"nitro-recreate-refused": recreate,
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

// The recreate refusal as the API returns it (whole, since #1675) and as
// the product builds it passes; the kit cuts only what it shows.
func TestM2EKSRecreateRefusedAsTheAPIReturnsIt(t *testing.T) {
	apiMsg := m2eProductRefusals(t)["nitro-recreate-refused"]
	full := fmt.Sprintf(goLiteral(t, "internal/service/ownership_lease_runtimes.go", `(?:return fmt\.Errorf|fmt\.Sprintf)\(("failover\.policy=recreate is not available[^"]*"), chosenRuntime, why\)`),
		"firecracker-nitro", goLiteral(t, "internal/service/ownership_lease_runtimes.go", `case models\.RuntimeFirecrackerNitro:\s*why = ("[^"]*")`))
	for name, msg := range map[string]string{"as the API returns it": apiMsg, "whole": full} {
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

// m2eShellFuncs is each function in a kit script, by name: a one-line
// function's line, or a function's lines up to its closing "}".
func m2eShellFuncs(t *testing.T, rel string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(k8sFile(t, rel))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	def := regexp.MustCompile(`^([a-z_0-9]+)\(\) *\{(.*)$`)
	out := map[string]string{}
	for i := 0; i < len(lines); i++ {
		m := def.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		if rest := strings.TrimSpace(m[2]); rest != "" && !strings.HasPrefix(rest, "#") {
			out[m[1]] = lines[i]
			continue
		}
		var b strings.Builder
		for j := i; j < len(lines); j++ {
			b.WriteString(lines[j] + "\n")
			if lines[j] == "}" {
				i = j
				break
			}
		}
		out[m[1]] = b.String()
	}
	return out
}

// m2eRemote is what a dry run stands in for, by command: a kind of the
// form remote:<command> needs the function to call it.
var m2eRemote = map[string]*regexp.Regexp{
	"aws":       regexp.MustCompile(`\baws\b`),
	"kubectl":   regexp.MustCompile(`\bkr\b|\bkubectl\b|(^|[\s(;])k -`),
	"helm":      regexp.MustCompile(`\bhm\b`),
	"curl":      regexp.MustCompile(`\bcurl\b`),
	"api":       regexp.MustCompile(`\bapi (GET|POST|PUT|DELETE)\b`),
	"node_sh":   regexp.MustCompile(`\bnode_sh\b`),
	"terraform": regexp.MustCompile(`\bterraform\b`),
}

// m2eNone is why a dry branch skips no command at all.
var m2eNone = map[string]string{
	"verdict":     "a dry run judges nothing",
	"wait":        "a dry run does not wait",
	"placeholder": "a stand-in value for a remote answer",
	"state":       "a dry run writes no run state",
	"guard":       "a dry run may do what a paid run is refused (M2E_PREBUILT), and skips nothing",
	"note":        "a dry run only prints one line more, and skips nothing (the call itself goes through x)",
}

// Every command a dry run skips is remote, or a local tool the preflight
// builds and tries, or local work a test runs for real offline: the x
// calls (dry runs print them), and every function with a dry branch in
// m2-eks.sh, proof.sh and m1-lib.sh (which m2-eks.sh sources), one line or
// many. A new one fails here until it says which. "remote" is a fixed
// list of commands the function must call (aws, kubectl, helm, curl, the
// API, a node shell, terraform), and a remote reason for an x call is only
// for aws, kubectl, helm and curl; "none" is a fixed list of reasons.
func TestM2EKSDrySkippedLocalCommands(t *testing.T) {
	xCalls := map[string]string{
		"kubectl":          "remote:kubectl",
		"helm":             "remote:helm",
		"aws":              "remote:aws",
		"curl":             "remote:curl",
		"cluster.sh":       "test:TestClusterUpWaitsForEveryAPIAddress",
		"spa-pod.sh":       "test:TestSPAPodRunsTheBenchInAJob",
		"m2/leak-check.sh": "test:TestM2LeakCheckIsReadOnly",
		"run_leak_check":   "test:TestLeakCheckFindsManagedMachinesByID",
		"aerolvm":          "preflight:pf_aerolvm",
		"envbox-seal":      "preflight:pf_envbox_seal",
	}
	dryFns := map[string]string{
		"m2-eks/m2-eks.sh:result":               "none:verdict",
		"m2-eks/m2-eks.sh:chart_dir":            "preflight:pf_envbox_seal",
		"m2-eks/m2-eks.sh:step_up":              "none:state",
		"m2-eks/m2-eks.sh:bucket_name":          "remote:aws",
		"m2-eks/m2-eks.sh:step_build":           "remote:aws; remote:kubectl",
		"m2-eks/m2-eks.sh:step_base":            "remote:curl",
		"m2-eks/m2-eks.sh:pool_room":            "remote:kubectl",
		"m2-eks/m2-eks.sh:nitro_boot_evidence":  "remote:node_sh; test:TestM2EKSNitroBootEvidence",
		"m2-eks/m2-eks.sh:nitro_console_by_tag": "remote:aws",
		"m2-eks/m2-eks.sh:pool_nodes":           "remote:kubectl; remote:node_sh",
		"m2-eks/m2-eks.sh:publish_issuer":       "remote:curl; test:TestM2EKSIssuerReady",
		"m2-eks/m2-eks.sh:kms_aws":              "test:TestM2RefusesAPythonWithoutBoto3",
		"m2-eks/m2-eks.sh:step_kms_up":          "none:state",
		"m2-eks/m2-eks.sh:down_kms":             "test:TestM2EKSDownCleansKMS",
		"m2-eks/m2-eks.sh:step_kms_down":        "none:state; test:TestM2EKSDownCleansKMS",
		"m2-eks/m2-eks.sh:verify_pool":          "none:verdict",
		"m2-eks/m2-eks.sh:bench_up":             "remote:kubectl",
		"m2-eks/m2-eks.sh:bench":                "remote:kubectl; test:TestM2EKSVMBenchReadsALongServerTiming",
		"m2-eks/m2-eks.sh:n1_stats":             "preflight:pf_n1_stats",
		"m2-eks/m2-eks.sh:step_kvm_n1":          "test:TestSPAPodRunsTheBenchInAJob; test:TestM2EKSKVMSpaSplitAndCPU; test:TestM2EKSKVMDiagIsOptIn; test:TestM2EKSKVMDiagDryRun",
		"m2-eks/m2-eks.sh:io_sampler_start":     "remote:kubectl; test:TestM2EKSIOSamplerStartStop; preflight:pf_kvm_diag",
		"m2-eks/m2-eks.sh:walcore_ship":         "remote:kubectl; test:TestM2EKSWalcoreShip",
		"m2-eks/m2-eks.sh:worker_cpu":           "remote:kubectl; test:TestM2EKSWorkerCPUReadsTheContainersGroup",
		"m2-eks/m2-eks.sh:worker_cgroup":        "remote:kubectl; test:TestM2EKSWorkerCgroup",
		"m2-eks/m2-eks.sh:nitro_pool_counters":  "remote:kubectl; remote:curl; test:TestM2EKSNitroPoolCounters",
		"m2-eks/m2-eks.sh:step_nitro_n1":        "test:TestM2EKSNitroParkedBar",
		"m2-eks/m2-eks.sh:step_final":           "none:verdict",
		"m2-eks/m2-eks.sh:step_down":            "remote:aws",
		"m2-eks/m2-eks.sh:cost_check":           "preflight:pf_cost",
		"m2-eks/m2-eks.sh:pf_credentials":       "remote:aws; test:TestM2EKSPreflightCredentials",
		"m2-eks/m2-eks.sh:local_preflight":      "none:guard; test:TestM2EKSPrebuiltIsForTestsAndDryRuns",
		"m2-eks/m2-eks.sh:on_exit":              "none:state",
		"m2-eks/proof.sh:parked_ids":            "remote:node_sh",
		"m2-eks/proof.sh:zone_of":               "remote:kubectl",
		"m2-eks/proof.sh:worker_in_zone":        "none:verdict",
		"m2-eks/proof.sh:other_worker":          "none:verdict",
		"m2-eks/proof.sh:first_worker":          "none:verdict",
		"m2-eks/proof.sh:placement_of":          "remote:api",
		"m2-eks/proof.sh:pod_gone":              "remote:kubectl",
		"m2-eks/proof.sh:kept_counting":         "none:verdict",
		"m2-eks/proof.sh:c_zones":               "none:verdict",
		"m2-eks/proof.sh:c_egress":              "none:verdict; remote:kubectl",
		"m2-eks/proof.sh:c_recreate_refused":    "none:verdict; test:TestM2EKSNitroRecreateRefused",
		"m2-eks/proof.sh:c_drain":               "none:wait; none:verdict",
		"m2-eks/proof.sh:c_lost_worker":         "none:wait; none:verdict; test:TestM2EKSLostWorkerFindsParkedVMs",
		"m2-eks/proof.sh:c_lease":               "none:verdict; remote:node_sh",
		"m2-eks/proof.sh:f_kvm_snapshot":        "none:verdict",
		"m2-eks/proof.sh:f_stop_start":          "none:wait; none:verdict",
		"m2-eks/proof.sh:devshm_result":         "none:verdict; test:TestM2EKSConfProof",
		"m2-eks/proof.sh:refused":               "none:verdict; test:TestM2EKSNoExecNeedsTheSealedMessage",
		"m2-eks/proof.sh:f_nitro_refusals":      "none:verdict; remote:api",
		"m2-eks/proof.sh:conf_info":             "none:verdict; remote:api",
		"m2-eks/proof.sh:conf_proof_steps":      "none:verdict; none:wait; test:TestM2EKSConfProof; test:TestM2EKSConfProofSealsARealBox",
		"m2-eks/proof.sh:disk_kept":             "none:verdict; test:TestM2EKSConfProof",
		"m2-eks/proof.sh:cli":                   "preflight:pf_aerolvm",
		"m2-eks/proof.sh:seal_env":              "preflight:pf_envbox_seal; test:TestM2EKSConfProofSealsARealBox",
		"m2-eks/proof.sh:pinned_image":          "remote:curl",
		"m2-eks/proof.sh:probe_image":           "remote:aws; test:TestM2EKSProbeImageAndECRLogin",
		"m2-eks/proof.sh:ecr_auth_file":         "remote:aws; test:TestM2EKSProbeImageAndECRLogin",
		"m2-eks/proof.sh:presign_put":           "preflight:pf_presign; test:TestM2EKSPresignIsSigV4",
		"m2-eks/proof.sh:link_works":            "remote:aws; test:TestM2EKSLinkWorks",
		"m2-eks/proof.sh:canary_put":            "remote:aws",
		"m2-eks/proof.sh:audited":               "none:verdict; test:TestM2EKSAuditReadsEveryPage",
		"m2-eks/proof.sh:audited_on":            "none:verdict; test:TestM2EKSAuditReadsEveryPage",
		"m1/m1-lib.sh:result":                   "none:verdict",
		"m1/m1-lib.sh:x":                        "none:placeholder",
		"m1/m1-lib.sh:cluster_up":               "none:note",
		"m1/m1-lib.sh:kr":                       "remote:kubectl",
		"m1/m1-lib.sh:tfout":                    "remote:terraform",
		"m1/m1-lib.sh:refresh_credentials":      "remote:aws",
		"m1/m1-lib.sh:gate":                     "remote:kubectl",
		"m1/m1-lib.sh:same_account":             "none:verdict",
		"m1/m1-lib.sh:wait_until":               "none:wait",
		"m1/m1-lib.sh:gw_keeper_start":          "remote:kubectl",
		"m1/m1-lib.sh:gw_up":                    "remote:curl",
		"m1/m1-lib.sh:token_file":               "remote:kubectl",
		"m1/m1-lib.sh:api":                      "remote:curl",
		"m1/m1-lib.sh:create":                   "remote:api",
		"m1/m1-lib.sh:owner":                    "remote:api",
		"m1/m1-lib.sh:start_counter":            "none:verdict",
		"m1/m1-lib.sh:count_of":                 "none:verdict",
		"m1/m1-lib.sh:worker_pods":              "remote:kubectl",
		"m1/m1-lib.sh:machine_of":               "remote:kubectl",
		"m1/m1-lib.sh:worker_on":                "remote:kubectl",
		"m1/m1-lib.sh:mode_of":                  "remote:kubectl",
		"m1/m1-lib.sh:switched_to":              "none:placeholder",
		"m1/m1-lib.sh:uid_of":                   "remote:kubectl",
		"m1/m1-lib.sh:helper":                   "remote:kubectl",
		"m1/m1-lib.sh:node_sh":                  "remote:kubectl",
		"m1/m1-lib.sh:verify":                   "preflight:pf_aerolvm",
		"m1/m1-lib.sh:diag":                     "remote:kubectl",
		"m1/m1-lib.sh:record_ids":               "remote:aws",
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
	check := func(what, cover, body string, xRemoteOnly bool) {
		for _, c := range strings.Split(cover, "; ") {
			kind, name, _ := strings.Cut(c, ":")
			switch kind {
			case "remote":
				re, ok := m2eRemote[name]
				switch {
				case !ok:
					t.Errorf("%s: remote:%s is not one of the remote commands", what, name)
				case xRemoteOnly && name != "aws" && name != "kubectl" && name != "helm" && name != "curl":
					t.Errorf("%s: an x call is remote only for aws, kubectl, helm and curl, not %s", what, name)
				case body != "" && !re.MatchString(body):
					t.Errorf("%s: says remote:%s, but calls no %s", what, name, name)
				}
			case "preflight":
				if !regexp.MustCompile(`pf_try "[^"]+" ` + name + ` `).MatchString(preflight) {
					t.Errorf("%s: local_preflight runs no %s", what, name)
				}
			case "test":
				if !tests[name] {
					t.Errorf("%s: no test %s in this package", what, name)
				}
			case "none":
				if _, ok := m2eNone[name]; !ok || xRemoteOnly {
					t.Errorf("%s: none:%s is not a reason a dry branch may skip nothing", what, name)
				}
			default:
				t.Errorf("%s: %q is not remote:, preflight:, test: or none:", what, c)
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
				check("x "+cmd, cover, "", true)
			}
		}
	}
	for c := range xCalls {
		if !got[c] {
			t.Errorf("x %s is listed but no longer called: drop it", c)
		}
	}
	dry := regexp.MustCompile(`"\$dry" [!=]= 1`)
	seen := map[string]bool{}
	for _, f := range []string{"m2-eks/m2-eks.sh", "m2-eks/proof.sh", "m1/m1-lib.sh"} {
		for fn, body := range m2eShellFuncs(t, f) {
			var code []string
			for _, l := range strings.Split(body, "\n") {
				if !strings.HasPrefix(strings.TrimSpace(l), "#") {
					code = append(code, l)
				}
			}
			if !dry.MatchString(strings.Join(code, "\n")) {
				continue
			}
			k := f + ":" + fn
			seen[k] = true
			cover, ok := dryFns[k]
			if !ok {
				t.Errorf("%s has a dry branch and is listed nowhere: say how what it skips is covered", k)
				continue
			}
			check(k, cover, strings.Join(code, "\n"), false)
		}
	}
	for k := range dryFns {
		if !seen[k] {
			t.Errorf("%s is listed but has no dry branch: drop it", k)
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
		// The version alone is not enough: servers must say they sign.
		{"signing off at version 25", `{"on":false,"active_fsm_ops_version":25}`, "A", false, "SAY issuer: servers do not sign at cluster version 25+ after 15 min (on=false, version 25): not published"},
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

// conf-wall asks verify for the sealed probe with the run's probe image by
// its digest, the run's ECR login in a 0600 file (gone once verify is
// done), the role tag the run's role trusts and that role; reads only
// verify's sealed line, and its evidence masked; and deletes the probe's
// sandbox again (verify deletes it; the kit's own delete is the backstop,
// so a 404 is fine), by the ID the line names or, when verify printed no
// line, by the ID of its stderr note.
func TestM2EKSConfWall(t *testing.T) {
	got, out := m2eProof(t, m2eConfStub+`conf_wall the-run-role
result INFO args "$(cat "$sd/wall-args")"
result INFO deleted "$(cat "$sd/deleted" 2>/dev/null)"
result INFO evidence "$(jq -c '.checks | length' "$sd/evidence/conf-wall.json")"
result INFO auth "$(jq -r '.server + " " + .username' "$sd/wall-auth") mode $(cat "$sd/wall-auth-mode")"
result INFO auth-left "$([[ -e "$sd/ecr-auth.json" ]] && echo yes || echo no)"
result INFO evidence-pass "$(grep -c ECR-PASS-NEVER-PRINTED "$sd/evidence/conf-wall.json" || true)"
: > "$sd/deleted"
WALL=none conf_wall the-run-role
result INFO deleted-after-a-dead-verify "$(cat "$sd/deleted" 2>/dev/null)"
: > "$sd/deleted"; rm -f "$sd/evidence/cli.err"
WALL=dead conf_wall the-run-role
result INFO after-a-silent-verify "went on, deleted [$(cat "$sd/deleted" 2>/dev/null)]"
WALL=long conf_wall the-run-role
result INFO after-a-long-line "went on, deleted [$(cat "$sd/deleted" 2>/dev/null)]"
# An ID with 12 digits in a row: the mask would make it <account>, so the
# backstop reads it before the mask, from the line and from the note.
: > "$sd/deleted"
WALL_ID=sb-123456789012x conf_wall the-run-role
result INFO a-12-digit-id-from-the-line "$(cat "$sd/deleted")"
result INFO the-evidence-masks-it "$(grep -c 123456789012 "$sd/evidence/conf-wall.json" || true)"
: > "$sd/deleted"
WALL=none WALL_ID=sb-x210987654321 conf_wall the-run-role
result INFO a-12-digit-id-from-the-note "$(cat "$sd/deleted")"
result INFO the-note-in-evidence-is-masked "$(grep -c 210987654321 "$sd/evidence/cli.err" || true)"
result INFO raw-files-left "$(ls "$sd"/conf-wall.raw.* "$sd/ecr-auth.json" 2>/dev/null | wc -l | tr -d ' ')"
result INFO raw-modes-while-verify-runs "$(cat "$sd/wall-raw-modes")"
# An ID that is not of the shape AerolVM gives never reaches drop_made's
# unquoted loop.
: > "$sd/deleted"
WALL_ID='sb-*' conf_wall the-run-role
result INFO an-odd-id-deleted "[$(cat "$sd/deleted")]"
made 'a b'; made 'sb-0123456789abcdef'; made '$(x)'; made "$(printf 'x%.0s' {1..65})"
result INFO made-kept "$(tr '\n' ' ' < "$sd/check-sandboxes")"`)
	for _, w := range []string{
		"PASS conf-wall the probe sandbox sb-w, on worker aerolvm-worker-a (pool conf): no answer from",
		"INFO args k8s verify --namespace aerolvm-system --worker-namespace aerolvm-workers --release aerolvm --cluster aerolvm --skip-signatures" +
			" --probe-runtimes gvisor --probe-image public.ecr.aws/docker/library/alpine:3.20 --sealed-probe" +
			" --sealed-probe-image reg.example/m2t/aerolvm-netprobe@sha256:0000000000000000000000000000000000000000000000000000000000000001" +
			" --sealed-probe-registry-auth-file ",
		"/ecr-auth.json --role-tag kms --aws-role-arn the-run-role --json",
		"INFO deleted sb-w", "INFO evidence 2", "INFO auth reg.example AWS mode 600", "INFO auth-left no", "INFO evidence-pass 0",
		"FAIL conf-wall verify printed no line for the sealed probe", "INFO deleted-after-a-dead-verify sb-v",
		// No line and no stderr at all, or a line longer than a pipe holds:
		// pipefail is on, and the proof must still go on.
		"INFO after-a-silent-verify went on, deleted []",
		"FAIL conf-wall the probe sandbox sb-w, on worker aerolvm-worker-a (pool conf): reached 10.0.1.5:8080/tcp (took the connection), xxx",
		"INFO after-a-long-line went on, deleted [sb-w]",
		"INFO a-12-digit-id-from-the-line sb-123456789012x", "INFO the-evidence-masks-it 0",
		"INFO a-12-digit-id-from-the-note sb-x210987654321", "INFO the-note-in-evidence-is-masked 0", "INFO raw-files-left 0",
		"INFO raw-modes-while-verify-runs 600 600", "INFO an-odd-id-deleted []", "INFO made-kept sb-0123456789abcdef",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("results lack %q:\n%s\n%s", w, got, out)
		}
	}
	if n := len(regexp.MustCompile(`(?m)^(PASS|FAIL|NOT-PROVEN) conf-wall `).FindAllString(got, -1)); n != 7 {
		t.Errorf("%d conf-wall lines, want one a run (seven):\n%s", n, got)
	}
}

// probe_image and ecr_auth_file outside a dry run: the image's digest from
// the run's own ECR repository (<run>/aerolvm-netprobe, at the run's tag),
// none for another repository, and the ECR login in a file only this user
// reads, its password on no command line (the AWS CLI's or jq's: any user
// on the machine can read those).
func TestM2EKSProbeImageAndECRLogin(t *testing.T) {
	got, out := m2eProof(t, `T1=v0.0.0-m2eks.1
tfout() { case "$1" in ecr_registry) echo reg.example/m2t ;; region) echo us-east-1 ;; esac; }
aws() {
  printf '%s\n' "$*" >> "$sd/aws-args"
  case "$*" in
    "ecr describe-images --region us-east-1 --repository-name m2t/aerolvm-netprobe --image-ids imageTag=v0.0.0-m2eks.1 --query imageDetails[0].imageDigest --output text")
      echo "sha256:$(printf '%064d' 7)" ;;
    "ecr get-login-password --region us-east-1") echo THE-ECR-PASS ;;
    *) return 1 ;;
  esac
}
result INFO image "$(probe_image)"
if name=other probe_image > /dev/null; then result INFO other found; else result INFO other none; fi
jq() { printf '%s\n' "$*" >> "$sd/jq-args"; command jq "$@"; }
ecr_auth_file "$sd/a.json"
unset -f jq
result INFO auth "$(jq -c . "$sd/a.json")"
result INFO mode "$(stat -c %a "$sd/a.json" 2>/dev/null || stat -f %Lp "$sd/a.json")"
result INFO pass-in-args "$(cat "$sd/aws-args" "$sd/jq-args" | grep -c THE-ECR-PASS || true) of $(cat "$sd/jq-args" | wc -l | tr -d ' ') jq calls"
aws() { return 1; }
if ecr_auth_file "$sd/b.json"; then result INFO no-login made; else result INFO no-login refused; fi`)
	for _, w := range []string{
		"INFO image reg.example/m2t/aerolvm-netprobe@sha256:0000000000000000000000000000000000000000000000000000000000000007",
		"INFO other none",
		`INFO auth {"server":"reg.example","username":"AWS","password":"THE-ECR-PASS"}`, "INFO mode 600",
		"INFO pass-in-args 0 of 1 jq calls", "INFO no-login refused",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("results lack %q:\n%s\n%s", w, got, out)
		}
	}
}

// The line conf-wall reads is verify's sealed probe line: the probe rule
// (cmd/aerolvm k8sRuleProbe) with the sealed runtime (k8sSealedRuntime) in
// it. A rename in either would leave conf-wall reading no line.
func TestM2EKSConfWallReadsVerifysLine(t *testing.T) {
	proof := readRepoFile(t, "integration-tests", "k8s", "m2-eks", "proof.sh")
	kit := regexp.MustCompile(`(?m)^conf_wall_rule="([^"]+)"$`).FindStringSubmatch(proof)
	rule := regexp.MustCompile(`(?m)^\s*k8sRuleProbe\s*= "([^"]+)"$`).FindStringSubmatch(readRepoFile(t, "cmd", "aerolvm", "k8s.go"))
	runtime := regexp.MustCompile(`(?m)^\s*k8sSealedRuntime = "([^"]+)" \+ models\.RuntimeFirecrackerNitro$`).FindStringSubmatch(readRepoFile(t, "cmd", "aerolvm", "k8s_sealedprobe.go"))
	if kit == nil || rule == nil || runtime == nil {
		t.Fatalf("not found: the kit's %v, verify's rule %v, its sealed runtime %v", kit, rule, runtime)
	}
	if want := strings.Replace(rule[1], "<runtime>", runtime[1]+models.RuntimeFirecrackerNitro, 1); kit[1] != want {
		t.Fatalf("conf-wall reads %q, verify writes %q", kit[1], want)
	}
}

// conf-wall's image is built and pushed by the run itself: the build job
// compiles the probe from the run's source and builds it from the release's
// own Dockerfile, and the run makes its ECR repository.
func TestM2EKSBuildsTheProbeImage(t *testing.T) {
	job := readRepoFile(t, "integration-tests", "k8s", "m2-eks", "build-job.yaml")
	for _, want := range []string{
		`CGO_ENABLED=0 go build -trimpath -ldflags "$ld" -o "$d/aerolvm-netprobe" ./cmd/aerolvm-netprobe`,
		"img aerolvm-netprobe netprobe.Dockerfile",
	} {
		if !strings.Contains(job, want) {
			t.Errorf("build-job.yaml lacks %q", want)
		}
	}
	if !strings.Contains(readRepoFile(t, "integration-tests", "k8s", "m2-eks", "m2-eks.sh"), "--ecr aerolvm,aerolvm-runtime,aerolvm-operator,aerolvm-netprobe ") {
		t.Error("m2-eks.sh makes no aerolvm-netprobe ECR repository")
	}
	if _, err := os.Stat(filepath.Join(repoRoot(t), "packaging", "images", "netprobe.Dockerfile")); err != nil {
		t.Errorf("the image's Dockerfile: %v", err)
	}
}

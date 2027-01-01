package safety

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The one-click EKS stack's installer, run for real against stub tools:
// kubectl, helm, aws, aerolvm and curl only log what they are asked, so the
// test sees every manifest the installer applies, every values file it
// gives helm and the answer it sends CloudFormation. No network, no AWS.

// eksInstallerEnv is what CodeBuild, the CodeBuild project and the Install
// custom resource give the installer in a live stack, with plain values.
func eksInstallerEnv() map[string]string {
	return map[string]string{
		// CodeBuild and the project.
		"AWS_REGION": "us-east-1", "CODEBUILD_BUILD_ID": "aerolvm-installer:build-1",
		"CLUSTER_NAME": "aerolvm", "NODE_ROLE": "aerolvm-NodeRole-1", "CLUSTER_SECURITY_GROUP": "sg-0123456789abcdef0",
		"LOG_GROUP": "/aerolvm/aerolvm/installer",
		// The Helper Lambda.
		"ACTION": "Create", "RESPONSE_URL": "https://cloudformation.example/response", "STACK_ID": "arn:aws:cloudformation:us-east-1:111122223333:stack/aerolvm/1",
		"REQUEST_ID": "request-1", "LOGICAL_RESOURCE_ID": "Install", "PHYSICAL_RESOURCE_ID": "Install-1",
		// The Install custom resource.
		"INSTALLER_REVISION": "1", "AEROLVM_VERSION": "0.7.7", "ZONES": "us-east-1a,us-east-1b,us-east-1c",
		"WORKER_INSTANCE_TYPE": "m7i.xlarge", "WORKER_CPU": "4", "WORKER_MEMORY_GIB": "16", "WORKER_DISK_GIB": "100",
		"WORKER_ALLOC_MIB": "14735", "NESTED_ALLOC_MIB": "14075",
		"MAX_WORKERS": "6", "NITRO_SANDBOXES": "Disabled", "NITRO_MEMPOOL": "6G@0",
		"RAFT_LOG_DISK": "gp3",
	}
}

// stackInstallerStubs log each call to $STUB_LOG, with the run's folder
// written back as /tmp and the time in sandbox names as N, so two runs log
// the same bytes. The port-forward runs in the background, so it logs
// nothing: its line could land anywhere among the next calls. An apply
// reads its input before it logs, so the command piped into it (which
// logs first) is always above it.
var stackInstallerStubs = map[string]string{
	// A Secret made from stdin (managed mode: the enrollment token, the
	// wrapped data ring) keeps its data in a file of its own under
	// $STUB_SECRETS, never in the log, and prints only its name. The
	// cell's root, which aerolvm k8s install makes on its own machine and
	// creates as Secret cert-manager/aerolvm-root-ca (#2783, #2799), comes
	// as a JSON document with its private key, its data last. Any Secret
	// sent as a document, JSON (with spaces or without) or YAML (a List's
	// items too), gets a line that says its data is not shown, then the
	// document up to its data or stringData (kind, name, namespace,
	// labels, type), never the data (#2807). A one-line JSON document
	// whose data does not come last is not shown at all. Last, whatever
	// the kind, no line naming tls.key or PRIVATE is logged (#2810
	// review). The cluster has no root Secret until that create (or with
	// STUB_ROOT_EXISTS, a run after the first).
	// STUB_CM_ROOT: cert-manager made the root (Certificate aerolvm-root),
	// as for a cell installed before v0.8.3. STUB_RECORD: the install
	// record's ConfigMap, as a run after the first finds it.
	// STUB_CAS_READY: the CAs' Certificates are Ready already.
	// aerolvm k8s install (the real CLI, in managed mode) calls kubectl too,
	// with --context first: names are found by the word before them. A
	// cert-manager is there once its manifest is applied.
	"kubectl": `case " $* " in *" port-forward "*) exec sleep 30 ;; esac
after() { local p="" a; for a in "${@:2}"; do [ "$p" = "$1" ] && { printf '%s' "$a"; return; }; p="$a"; done; }
case " $* " in *" --force-conflicts -f "*cert-manager.yaml*) : >"$WORK/cert-manager-applied" ;; esac
body=""
case " $* " in *" -f - "*) body="$(cat)" ;; esac
name="" prev=""
for a in "$@"; do [ "$prev" = generic ] && name="$a"; prev="$a"; done
case " $* " in *"=/dev/stdin "*) cat >"$STUB_SECRETS/$name" ;; esac
log "kubectl $*"
case " $* " in
  *" -f - "*)
    out="$body"
    if printf '%s\n' "$body" | grep -Eq '"kind"[[:space:]]*:[[:space:]]*"Secret"|^[[:space:]-]*kind:[[:space:]]*Secret[[:space:]]*$'; then
      echo "<a Secret; its data not shown>" >>"$STUB_LOG"
      if [[ "$body" != *$'\n'* ]]; then
        # One line of JSON: up to its data, closed; nothing if the data
        # comes first.
        out="$(printf '%s' "$body" | sed -E 's/,[[:space:]]*"(data|stringData)"[[:space:]]*:.*$//')"
        if [[ "$out" == "$body" ]]; then out=""; else out="$out}"; fi
      else
        # YAML, a List's items too, or JSON over lines: up to the first
        # data or stringData key, at any depth.
        out="$(printf '%s\n' "$body" | awk '/^[[:space:]-]*"?(data|stringData)"?[[:space:]]*:/ { exit } { print }')"
      fi
    fi
    # Last, whatever the kind: no line that names a TLS key or holds a
    # PEM private key.
    [ -z "$out" ] || printf '%s\n' "$out" | grep -v -e 'tls\.key' -e PRIVATE | sed -e "s#$WORK#/tmp#g" >>"$STUB_LOG"
    echo "---- end" >>"$STUB_LOG" ;;
esac
case " $* " in
  *" create -f - "*) [ -z "${STUB_RING_CREATE_FAIL:-}" ] || [[ "$body" != *"name: aerolvm-data-ring-wrapped"* ]] || { echo 'Error from server (AlreadyExists): secrets "aerolvm-data-ring-wrapped" already exists' >&2; exit 1; }
    [[ "$body" != *'"name":"aerolvm-root-ca"'* ]] || : >"$WORK/root-created" ;;
  *" get secret aerolvm-root-ca "*"--ignore-not-found"*) [ ! -f "$WORK/root-created" ] && [ -z "${STUB_ROOT_EXISTS:-}" ] || echo secret/aerolvm-root-ca ;;
  *" get certificates.cert-manager.io aerolvm-root "*"--ignore-not-found"*) [ -z "${STUB_CM_ROOT:-}" ] || echo certificate.cert-manager.io/aerolvm-root ;;
  *" get configmap aerolvm-install."*"--ignore-not-found"*) printf '%s' "${STUB_RECORD:-}" ;;
  *" create secret generic "*) printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\n' "$name" ;;
  # The worker namespace, as helm makes it.
  *" get namespace aerolvm-workers "*) [ ! -f "$WORK/helm-installed" ] || printf 'aerolvm-workers\taerolvm\taerolvm-system' ;;
  *" -n aerolvm-workers get pods "*) echo '{"items":[]}' ;;
  *" get secret aerolvm-root-ca "*) base64 <"$STUB_ROOT_CA" | tr -d '\n' ;;
  *" get secret aerolvm-data-plane-ca "*) base64 <"$STUB_DATA_PLANE_CA" | tr -d '\n' ;;
  *" get secret aerolvm-data-ring-wrapped "*) [ -z "${STUB_RING_GET_FAIL:-}" ] || exit 1; [ -z "${STUB_RING_EXISTS:-}" ] || echo secret/aerolvm-data-ring-wrapped ;;
  *" get crd aerolclusters.aerolvm.io "*) [ -z "${STUB_CRD_GET_FAIL:-}" ] || exit 1; [ -n "${STUB_NO_CRD:-}" ] || echo customresourcedefinition.apiextensions.k8s.io/aerolclusters.aerolvm.io ;;
  *" get aerolcluster aerolvm "*"{.reason}"*) printf '%s' "${STUB_ENROLLED_AT:-}" ;;
  *" get aerolcluster aerolvm "*) [ -z "${STUB_ENROLL_GET_FAIL:-}" ] || exit 1; printf '%s' "${STUB_ENROLLED:-}" ;;
  *" wait aerolcluster/aerolvm --for=condition=Enrolled "*) [ -z "${STUB_ENROLL_TIMEOUT:-}" ] || exit 1 ;;
  *" get pod aerolvm-ring-wrap "*"{.status.phase}"*) printf '%s' "${STUB_RING_PHASE:-Succeeded}" ;;
  *" get pod aerolvm-ring-wrap "*) printf '%s' "${STUB_RING_MESSAGE-}" ;;
  *" wait certificate/aerolvm-edge "*) [ -z "${STUB_EDGE_NOT_READY:-}" ] || exit 1 ;;
  *" get certificate aerolvm-edge "*) printf '%s' "${STUB_EDGE_CERT_AT-}" ;;
  *" get certificate "*) { [ -n "${STUB_CAS_READY:-}" ] || [ -f "$WORK/approved-$(after certificate "$@")" ]; } && printf True ;;
  *" get certificaterequests "*) printf '%s' "${STUB_CERT_REQUESTS-$STUB_CERT_REQUESTS_DEFAULT}" ;;
  *" patch certificaterequest "*) [ -z "${STUB_PATCH_FAIL:-}" ] || exit 1; cr="$(after certificaterequest "$@")"; : >"$WORK/approved-${cr%-*}" ;;
  *" get secret aerolvm-key-store "*) printf 'YXdza21z' ;;
  *" get secret "*) printf 'dG9rZW4=' ;;
  *" config current-context "*) echo arn:aws:eks:us-east-1:ACCOUNT:cluster/aerolvm ;;
  *" version -o json "*) echo '{"serverVersion":{"major":"1","minor":"36","gitVersion":"v1.36.0-eks"}}' ;;
  *" get nodes -o json "*) echo '{"items":[]}' ;;
  *" get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json "*)
    if [ -f "$WORK/cert-manager-applied" ]; then printf '%s' "$STUB_CM_DEPLOY"; else echo '{"items":[]}'; fi ;;
  *" get pv "*) [ -z "${STUB_PV_FAIL:-}" ] || exit 1; printf '%b' "${STUB_PVS:-}" ;;
  *" get pvc "*) [ -z "${STUB_PVC_FAIL:-}" ] || exit 1; printf '%b' "${STUB_PVCS:-}" ;;
  *" create namespace "*) printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n' "$3" ;;
esac`,
	"helm": `log "helm $*"
prev=""
for a in "$@"; do
  if [ "$prev" = -f ]; then
    echo "---- values ${a/#$WORK//tmp}" >>"$STUB_LOG"
    cat "$a" >>"$STUB_LOG"
    echo "---- end" >>"$STUB_LOG"
  fi
  prev="$a"
done
case " $* " in *" show values "*) cat "$STUB_CHART_VALUES" ;; *" show crds "*) [ -z "${STUB_FAIL_CRDS:-}" ] || exit 1; cat "$STUB_CHART_CRDS" ;; *" get values "*) printf '%s' "$STUB_HELM_VALUES" ;; esac
# The chart's release is the one asked for; a pulled chart is a stub
# file, whose checksum the test build of the CLI pins (eksRealCLI).
ver="" dir="" prev=""
for a in "$@"; do [ "$prev" = --version ] && ver="$a"; [ "$prev" = -d ] && dir="$a"; prev="$a"; done
case " $* " in *" upgrade --install aerolvm "*) : >"$WORK/helm-installed" ;; esac
case " $* " in
  *" show chart "*) printf 'apiVersion: v2\nname: aerolvm\nversion: %s\nappVersion: v%s\n' "$ver" "$ver" ;;
  *" pull "*) printf 'approver-policy stub chart\n' >"$dir/$(basename "$2")-$ver.tgz" ;;
esac`,
	// k8s install and k8s uninstall are the real CLI ($AEROLVM_REAL), which
	// a managed stack runs; the rest stand in for the CLI as before.
	"aerolvm": `log "aerolvm $*"
case "${1:-} ${2:-}" in "k8s install" | "k8s uninstall" | "k8s --help") exec "$AEROLVM_REAL" "$@" ;; esac
case "$1" in
  create) [ -n "${STUB_FAIL_RUNTIME:-}" ] && [[ " $* " == *" --runtime $STUB_FAIL_RUNTIME "* ]] && exit 1; echo sb-1 ;;
  exec) while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done; shift; "$@" ;;
  # A CLI with verify --no-probes when $STUB_NO_PROBES is set; that verify
  # fails when $STUB_VERIFY_FAIL is.
  k8s) case " $* " in
    *" --help "*) [ -z "${STUB_NO_PROBES:-}" ] || echo "  [--no-probes]" ;;
    *" --no-probes "*) [ -z "${STUB_VERIFY_FAIL:-}" ] || exit 1 ;;
  esac ;;
esac`,
	// The enrollment token's secret answers $STUB_TOKEN, as the CLI's
	// text output does: with a newline.
	// The edge's leftovers (the tagging API) are $STUB_EDGE_LBS and
	// $STUB_EDGE_TGS, as --output text gives them; with $STUB_EDGE_REFUSED
	// every delete of them is refused, as for one the lookup still lists
	// after it is gone. A load balancer read alone is gone unless it is in
	// $STUB_EDGE_LBS_STAY; with $STUB_EDGE_READ_DENIED no read is allowed.
	// With $STUB_ISSUER_DELETE_REFUSED the issuer bucket's documents stay.
	"aws": `log "aws $*"
case " $* " in
  *" secretsmanager get-secret-value "*) printf '%s\n' "${STUB_TOKEN-}" ;;
  *" resourcegroupstaggingapi get-resources "*" elasticloadbalancing:loadbalancer "*) printf '%s\n' "${STUB_EDGE_LBS-}" ;;
  *" resourcegroupstaggingapi get-resources "*" elasticloadbalancing:targetgroup "*) printf '%s\n' "${STUB_EDGE_TGS-}" ;;
  *" elbv2 describe-load-balancers "*)
    if [ -n "${STUB_EDGE_READ_DENIED:-}" ]; then
      echo "An error occurred (AccessDenied) when calling the DescribeLoadBalancers operation: denied" >&2; exit 254
    fi
    arn="" prev=""
    for a in "$@"; do [ "$prev" != --load-balancer-arns ] || arn="$a"; prev="$a"; done
    case " ${STUB_EDGE_LBS_STAY-} " in
      *" $arn "*) echo active ;;
      *) echo "An error occurred (LoadBalancerNotFound) when calling the DescribeLoadBalancers operation: not found" >&2; exit 254 ;;
    esac ;;
  *" elbv2 delete-"*|*" elbv2 wait "*) [ -z "${STUB_EDGE_REFUSED:-}" ] || exit 254 ;;
  *" s3api delete-object "*) [ -z "${STUB_ISSUER_DELETE_REFUSED:-}" ] || exit 254 ;;
esac`,
	// A download writes a file whose checksum line names the CLI; the answer
	// to CloudFormation (a PUT of a file) is kept. The edge's chart download
	// is logged; the others are not, so the default and managed goldens
	// stay as they were.
	"curl": `case " $* " in *" https://aws.github.io/eks-charts/"*) log "curl $*" ;; esac
out="" prev=""
for a in "$@"; do
  [ "$prev" = -o ] && out="$a"
  case "$a" in @*) [[ " $* " == *" -X PUT "* ]] && cp "${a#@}" "$STUB_RESPONSE" ;; esac
  prev="$a"
done
case "$out" in
  "") ;;
  */cert-manager.yaml) cp "$STUB_CERT_MANAGER" "$out" ;;
  # A managed stack checks the CLI's checksums.txt against the release
  # key (the test's key, in the script): $STUB_CLI_SIG signs the stub
  # checksums.txt. With $STUB_NO_CLI_SIG the release has none.
  */checksums.txt.sig) [ -z "${STUB_NO_CLI_SIG:-}" ] || exit 22; cp "$STUB_CLI_SIG" "$out" ;;
  # The sandboxes' issuer serves $STUB_ISSUER_DISCOVERY and
  # $STUB_ISSUER_JWKS; with $STUB_ISSUER_DOWN S3 refuses both.
  */issuer-discovery.json|*/issuer-jwks.json)
    log "curl $*"
    if [ -n "${STUB_ISSUER_DOWN:-}" ]; then echo "curl: (22) The requested URL returned error: 403" >&2; exit 22; fi
    case "$out" in
      */issuer-discovery.json) printf '%s' "${STUB_ISSUER_DISCOVERY-}" >"$out" ;;
      *) printf '%s' "${STUB_ISSUER_JWKS-}" >"$out" ;;
    esac ;;
  *) echo "0000 aerolvm_linux_amd64" >"$out" ;;
esac
exit 0`,
	// The time an approval is stamped with; sandbox names' times are
	// written as N by log.
	"date": `case "$*" in "-u +%Y-%m-%dT%H:%M:%SZ") echo 2026-12-29T00:00:00Z ;; *) exec /bin/date "$@" ;; esac`,
	// Every checksum passes, but one whose line has $STUB_BAD_SUM in it. The
	// edge's chart checksum is logged, as its download is.
	"sha256sum": `in="$(cat)"
case "$in" in *aws-load-balancer-controller*) log "sha256sum $* <<< $in" ;; esac
if [ -n "${STUB_BAD_SUM:-}" ]; then case "$in" in *"$STUB_BAD_SUM"*) exit 1 ;; esac; fi
exit 0`,
	// The retries' waits.
	"sleep":   `exit 0`,
	"tar":     `exit 0`,
	"install": `exit 0`,
}

type eksInstallerRun struct {
	log      string
	response map[string]any
	err      error
	output   string
	// secrets is each Secret made from stdin, by name: its data.
	secrets map[string]string
	// work is the run's folder, which the script took for /tmp.
	work string
}

// eksStubPrelude starts each of stackInstallerStubs: its log function.
const eksStubPrelude = "#!/usr/bin/env bash\n" +
	`log() { printf '%s\n' "$*" | sed -e "s#$WORK#/tmp#g" -e 's/launch-check-\([a-z-]*\)[0-9][0-9]*/launch-check-\1N/g' >>"$STUB_LOG"; }` + "\n"

// The stub kubectl never logs a Secret's data, in whatever form it comes:
// JSON with its data last (the root, k8sRootSecretDoc), JSON with its
// data first, JSON with spaces on one line or over many
// (json.MarshalIndent), YAML with data or stringData (a private key's
// base64, or a key in plain text), YAML after a "---", and a Secret in a
// YAML List. Only the document before the data is logged. Any other
// document is logged whole, but for any line naming tls.key or holding a
// PEM private key, which no document's log keeps (#2807, #2810 review).
func TestEKSStubKubectlHidesSecretData(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "kubectl")
	if err := os.WriteFile(stub, []byte(eksStubPrelude+stackInstallerStubs["kubectl"]+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const key = "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0t"
	for _, tc := range []struct {
		name, body string
		has, lacks []string
	}{
		{"JSON, data last",
			`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"aerolvm-root-ca","namespace":"cert-manager"},"type":"kubernetes.io/tls","data":{"tls.key":"` + key + `"}}`,
			[]string{"<a Secret; its data not shown>", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"aerolvm-root-ca","namespace":"cert-manager"},"type":"kubernetes.io/tls"}`},
			[]string{key, "tls.key"}},
		{"JSON, data first",
			`{"data":{"tls.key":"` + key + `"},"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`,
			[]string{"<a Secret; its data not shown>"},
			[]string{key, "tls.key", `"name":"x"`}},
		{"JSON, stringData",
			`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"},"stringData":{"tls.key":"-----BEGIN EC PRIVATE KEY-----"}}`,
			[]string{`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`},
			[]string{"PRIVATE", "tls.key"}},
		{"YAML, data",
			"apiVersion: v1\nkind: Secret\nmetadata:\n  name: aerolvm-root-ca\n  namespace: cert-manager\n  labels: {app.kubernetes.io/managed-by: aerolvm-install}\ntype: kubernetes.io/tls\ndata:\n  tls.crt: LS0tY2VydA==\n  tls.key: " + key + "\n",
			[]string{"<a Secret; its data not shown>", "kind: Secret\nmetadata:\n  name: aerolvm-root-ca\n  namespace: cert-manager\n  labels: {app.kubernetes.io/managed-by: aerolvm-install}\ntype: kubernetes.io/tls\n---- end"},
			[]string{key, "tls.key", "tls.crt", "\ndata:"}},
		{"YAML, stringData",
			"apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\nstringData:\n  tls.key: |\n    -----BEGIN EC PRIVATE KEY-----\n",
			[]string{"metadata:\n  name: x\n---- end"},
			[]string{"PRIVATE", "tls.key", "stringData"}},
		{"YAML, a ConfigMap",
			"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  a: b\n",
			[]string{"kind: ConfigMap", "data:\n  a: b"},
			[]string{"its data not shown"}},
		// The forms a28cba2's probe found logged whole.
		{"JSON with spaces, over lines (MarshalIndent)",
			"{\n  \"apiVersion\": \"v1\",\n  \"kind\": \"Secret\",\n  \"metadata\": {\"name\": \"x\"},\n  \"data\": {\"tls.key\": \"" + key + "\"}\n}",
			[]string{"<a Secret; its data not shown>", "  \"kind\": \"Secret\",\n  \"metadata\": {\"name\": \"x\"},\n---- end"},
			[]string{key, "tls.key", "\"data\""}},
		{"JSON with spaces, one line",
			`{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "x"}, "data": {"tls.key": "` + key + `"}}`,
			[]string{"<a Secret; its data not shown>", `{"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "x"}}`},
			[]string{key, "tls.key"}},
		{"YAML, a Secret in a List",
			"apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Secret\n  metadata:\n    name: x\n  data:\n    tls.key: " + key + "\n",
			[]string{"<a Secret; its data not shown>", "kind: List\nitems:\n- apiVersion: v1\n  kind: Secret\n  metadata:\n    name: x\n---- end"},
			[]string{key, "tls.key", "  data:"}},
		{"YAML after a document marker",
			"---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ndata:\n  tls.key: " + key + "\n",
			[]string{"<a Secret; its data not shown>", "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: x\n---- end"},
			[]string{key, "tls.key"}},
		// Not a Secret, but it names a TLS key and holds a PEM one: the
		// last filter drops both lines, and the rest is logged.
		{"a ConfigMap that holds a key",
			"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  tls.key: " + key + "\n  pem: -----BEGIN EC PRIVATE KEY-----\n  a: b\n",
			[]string{"kind: ConfigMap", "data:\n  a: b"},
			[]string{key, "tls.key", "PRIVATE", "its data not shown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "log")
			cmd := exec.Command("bash", stub, "create", "-f", "-")
			cmd.Stdin = strings.NewReader(tc.body)
			cmd.Env = append(os.Environ(), "STUB_LOG="+log, "WORK="+dir, "STUB_SECRETS="+dir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			raw, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.has {
				if !strings.Contains(string(raw), w) {
					t.Errorf("the log lacks %q:\n%s", w, raw)
				}
			}
			for _, w := range tc.lacks {
				if strings.Contains(string(raw), w) {
					t.Errorf("the log holds %q:\n%s", w, raw)
				}
			}
		})
	}
}

// runEKSInstaller runs the installer script with env and stub tools.
// chartValues is what `helm show values` of the release prints.
func runEKSInstaller(t *testing.T, script string, env map[string]string, chartValues string, extra map[string]string) eksInstallerRun {
	t.Helper()
	dir := t.TempDir()
	work, bin, secrets := filepath.Join(dir, "work"), filepath.Join(dir, "bin"), filepath.Join(dir, "secrets")
	for _, d := range []string{work, bin, secrets} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range stackInstallerStubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(eksStubPrelude+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	values := filepath.Join(dir, "chart-values.yaml")
	if err := os.WriteFile(values, []byte(chartValues), 0o600); err != nil {
		t.Fatal(err)
	}
	// The script writes its files to /tmp, as CodeBuild gives it; here
	// each run gets its own folder.
	if env["API_URL"] != "" {
		// A managed stack checks the CLI's release signature: here with
		// the test's key in place of the release key.
		script = eksTestReleaseKey(t, script)
	}
	path := filepath.Join(dir, "installer.sh")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(script, "/tmp", work)), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath, response := filepath.Join(dir, "calls.log"), filepath.Join(dir, "response.json")
	cmd := exec.Command("bash", path)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"WORK="+work, "STUB_LOG="+logPath, "STUB_RESPONSE="+response, "STUB_CHART_VALUES="+values,
		"STUB_CHART_CRDS="+filepath.Join(repoRoot(t), "charts", "aerolvm", "crds", "aerolvm.io_aerolclusters.yaml"),
		"STUB_CERT_MANAGER="+filepath.Join(repoRoot(t), "integration-tests", "safety", "testdata", "eks_stack", "cert-manager-controller.yaml"),
		"STUB_SECRETS="+secrets, `STUB_HELM_VALUES={"image": {"registry": "ghcr.io/aerol-ai", "tag": ""}}`,
		"STUB_CM_DEPLOY="+eksStubCertManagerDeploy,
		// An undecided request named for aerolvm-root is there too, with no
		// Certificate aerolvm-root behind it: a foreign request. A new
		// install, which makes its root itself (#2799), must leave it
		// alone. (A cell made before v0.8.3 does have that Certificate, and
		// the install approves its request: STUB_CM_ROOT, in
		// TestEKSStackIssuerGuardCases.)
		"STUB_CERT_REQUESTS_DEFAULT="+eksCertRequests([3]string{"aerolvm-root-1", "aerolvm-root", ""}, [3]string{"aerolvm-data-plane-ca-1", "aerolvm-data-plane-ca", ""}),
		"STUB_CLI_SIG="+eksCLISignature(t, "0000 aerolvm_linux_amd64\n"))
	if env["API_URL"] != "" {
		cmd.Env = append(cmd.Env, "AEROLVM_REAL="+eksRealCLI(t))
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	for k, v := range extra {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	run := eksInstallerRun{err: err, output: string(out), secrets: map[string]string{}, work: work}
	raw, _ := os.ReadFile(logPath)
	run.log = string(raw)
	if made, rerr := os.ReadDir(secrets); rerr == nil {
		for _, e := range made {
			data, _ := os.ReadFile(filepath.Join(secrets, e.Name()))
			run.secrets[e.Name()] = string(data)
		}
	}
	if raw, rerr := os.ReadFile(response); rerr == nil {
		if jerr := json.Unmarshal(raw, &run.response); jerr != nil {
			t.Fatalf("the answer to CloudFormation is not JSON: %v\n%s", jerr, raw)
		}
	}
	return run
}

func eksRunAnswer(run eksInstallerRun) (status, reason, verify string) {
	status, _ = run.response["Status"].(string)
	reason, _ = run.response["Reason"].(string)
	if d, ok := run.response["Data"].(map[string]any); ok {
		verify, _ = d["Verify"].(string)
	}
	return status, reason, verify
}

func eksChartValues(t *testing.T) string {
	t.Helper()
	return readRepoFile(t, "charts", "aerolvm", "values.yaml")
}

// eksInstallerRender is one run's in-cluster work as text: every call
// with its manifests and values, then the answer to CloudFormation.
func eksInstallerRender(t *testing.T, run eksInstallerRun) string {
	t.Helper()
	status, reason, verify := eksRunAnswer(run)
	return run.log + "---- respond\n" + status + "\n" + reason + "\n" + verify + "\n"
}

// TestEKSStackDefaultInstallIsPinned pins what a stack with the default
// settings does in its cluster, byte for byte: every manifest, values file,
// helm, kubectl and aerolvm call, and the answer to CloudFormation
// (testdata/eks_stack/default_install.golden). An option added to the stack
// must leave it alone. A change to the install that is meant shows up here
// first: check it, then run with AEROLVM_UPDATE_GOLDEN=1.
func TestEKSStackDefaultInstallIsPinned(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	run := runEKSInstaller(t, script, eksInstallerEnv(), eksChartValues(t), nil)
	if run.err != nil {
		t.Fatalf("the installer failed: %v\n%s", run.err, run.output)
	}
	if status, reason, _ := eksRunAnswer(run); status != "SUCCESS" {
		t.Fatalf("the installer answered %s: %s\n%s", status, reason, run.output)
	}
	got := eksInstallerRender(t, run)
	golden := filepath.Join(repoRoot(t), "integration-tests", "safety", "testdata", "eks_stack", "default_install.golden")
	if os.Getenv("AEROLVM_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with AEROLVM_UPDATE_GOLDEN=1 to write it)", err)
	}
	if got != string(want) {
		t.Fatalf("a stack with the default settings now installs differently from %s:\n%s", golden, lineDiff(string(want), got))
	}
}

// lineDiff lists the lines only one side has, for a readable failure.
func lineDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	for _, l := range w {
		if !slices.Contains(g, l) {
			b.WriteString("- " + l + "\n")
		}
	}
	for _, l := range g {
		if !slices.Contains(w, l) {
			b.WriteString("+ " + l + "\n")
		}
	}
	if b.Len() == 0 {
		return "(the same lines, in another order)"
	}
	return b.String()
}

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
)

// Every planted secret, by where it was planted. The default bundle must
// hold none of them: not in the archive, not in what the command prints.
var supportPlanted = map[string]string{
	// Failure paths (Phase 7 item 7): a failed image pull with a password
	// in the registry URL, a failed exec with a secret in its command, and a
	// Kubernetes event message with a token.
	"Pull-Pa55w0rd-7Q":                "registry password in a failed pull's URL: /health docker error, a metrics label, a pod's waiting message, an event message",
	"ExecSecret-9vK2":                 "secret in a failed exec's command: /ready reason, a metrics label, a member's unknown field, a terminated container's message, an event message",
	"EventToken-eyJhbGciOiJIUzI1NiJ9": "token in a Kubernetes event message",
	// Settings: env values, registry passwords, tokens and keys.
	"Sup3r-Secret-LogLevel": "a secret pasted into an allowlisted setting (SB_LOG_LEVEL) in the env file",
	"pat-EnvSecret-1111":    "SB_PAT_TOKEN in the env file",
	"base64KeyMaterial":     "SB_CREDENTIAL_ENCRYPTION_KEY in the env file",
	"GossipKey-2222":        "SB_GOSSIP_SECRET_KEY in the env file",
	"wJalrXUtnFEMIK7MDENG":  "SB_PLATFORM_VOLUMES_S3_SECRET_ACCESS_KEY in the env file",
	"MirrorPass-3333":       "a mirror URL with a password (SB_MIRROR_UPSTREAMS) in the env file",
	"cf-DnsToken-4444":      "SB_DNS_API_TOKEN in the env file",
	"RegistryPass-5555":     "REGISTRY_PASSWORD in the env file",
	"PodEnvToken-6666":      "SB_PAT_TOKEN inline in a pod's env",
	"PodAwsSecret-7777":     "AWS_SECRET_ACCESS_KEY inline in a pod's env",
	"PodLevelSecret-77aa":   "a secret inline in an allowlisted pod setting (SB_NODE_ROLE)",
	"AnnotationSecret-8888": "an AerolCluster annotation (last-applied-configuration)",
	"ConditionToken-9999":   "an AerolCluster condition message",
	"LabelSecret-aaaa":      "a node label",
	"ApiUrlPass-bbbb":       "a password in a node's api_url",
	"OwnerSecret-cccc":      "an owner label on a metric family that is not allowlisted",
	"TokenInMetric-dddd":    "a label on a metric family that is not allowlisted",
	"KubeErrToken-eeee":     "kubectl's stderr when a read fails",
	"ApiErrSecret-ffff":     "the message of a sandboxd error answer",
	agenttoolstest.Token:    "the admin token the command signs in with",
	// Lower-case secrets on allowlisted lines: no shape check stops these,
	// only a setting's fixed set of values does.
	"correct-horse-battery-staple":     "a lower-case passphrase in SB_SECRET_PROVIDER in the env file",
	"3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e": "an openssl rand -hex 16 value in SB_TLS_ISSUER in the env file",
	"s3cr3t.passw0rd":                  "a lower-case secret as one item of SB_HOST_RUNTIMES in a pod's env",
	// Addresses and names that are not the install's.
	"jdoe-acme-payroll":        "the user's folder in the env file's path",
	"payroll-gw.acme.internal": "a gateway host as a link metric's label value, and on a family under the old aerolvm_link_ prefix",
	"acme-payroll-agent-sb":    "a sandbox pod's name (its sandbox id), in the pod list and in an event",
	"q4-merger-rc1":            "a sandbox pod's image tag (the customer's image)",
	"SandboxEventToken-1212":   "a token in a sandbox pod's event message",
	// Review round 2: digit-only values on number and time lines, free
	// text in an event's reason and kind, and host names in link labels.
	"4111111111111111":               "a card number in SB_API_PORT in the env file",
	"987654321098765432109876543210": "30 digits in SB_RAFT_COMMIT_TIMEOUT in the env file",
	"98765432101.98765432101":        "a long decimal in SB_CPU_OVERPROVISION_FACTOR in the env file",
	"5550123456":                     "10 digits (a phone number) on SB_HOST_CPU_CORES, a count of 6 digits at most",
	"7770123456ns":                   "10 digits on SB_SHUTDOWN_TIMEOUT, a time of 6 digits at most",
	"36501d":                         "a token lifetime past the 36500 days sandboxd takes",
	"ghp_R2probeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA": "a GitHub token as the reason of a ConfigMap's event",
	"AcmePayrollMergerQ4":                       "a project name as the reason of a kept pod's event",
	"AcmePayrollJob":                            "another app's custom resource kind, in an event",
	"gw2.acme.internal":                         "a host as a link metric's key2 label",
	"gw3.acme.internal":                         "a host as a link metric's key3 label",
	"acme-tenant-gw":                            "a label on a link family that has none",
}

// supportOpScope is SB_OPERATOR_VOLUME_SCOPE as the rotation runbook pins
// it: "op-" and 16 hex of an unsalted SHA-256 of SB_PAT_TOKEN, a
// fingerprint of the admin token.
var supportOpScope = func() string {
	sum := sha256.Sum256([]byte("pat-EnvSecret-1111"))
	return "op-" + hex.EncodeToString(sum[:])[:16]
}()

func init() {
	supportPlanted[supportOpScope] = "SB_OPERATOR_VOLUME_SCOPE in the env file: sha256(SB_PAT_TOKEN)[:16]"
}

// supportFake is a sandboxd for the bundle tests. Its answers carry the
// planted secrets in every place a careless bundle would copy them from.
type supportFake struct {
	srv    *httptest.Server
	single bool
	// failing paths answer 500 with a secret in the message.
	failing map[string]bool
	// dropped paths close the connection without an answer.
	dropped map[string]bool
	calls   []string
}

func newSupportFake(t *testing.T) *supportFake {
	f := &supportFake{failing: map[string]bool{}, dropped: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *supportFake) serve(w http.ResponseWriter, r *http.Request) {
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if f.dropped[r.URL.Path] {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
		return
	}
	if f.failing[r.URL.Path] {
		writeFakeJSON(w, http.StatusInternalServerError, map[string]string{"error": "boom ApiErrSecret-ffff", "code": "Bad Code With Spaces"})
		return
	}
	switch r.URL.Path {
	case "/health":
		writeFakeJSON(w, http.StatusOK, map[string]any{"status": "degraded", "version": "v0.7.13", "sandboxes": 3,
			"docker": "pull failed: Get https://bob:Pull-Pa55w0rd-7Q@registry.example.com/v2/app: unauthorized",
			"caddy":  "ok", "ssh_gateway": "disabled", "cluster_topology": "split"})
		return
	case "/ready":
		writeFakeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready",
			"reason": `exec failed: sh -c 'curl -H "Authorization: Bearer ExecSecret-9vK2" https://api'`})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+agenttoolstest.Token {
		writeFakeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch r.URL.Path {
	case "/v1/cluster/members":
		if f.single {
			writeFakeJSON(w, http.StatusOK, map[string]any{"members": []any{}})
			return
		}
		writeFakeJSON(w, http.StatusOK, map[string]any{"members": []map[string]any{
			{"node_id": "srv-a", "role": "server", "alive": true, "version": "v0.7.13", "voter": true, "leader": true, "fsm_ops_version": 14,
				"api_url": "https://admin:ApiUrlPass-bbbb@srv-a:21212", "labels": map[string]string{"team": "LabelSecret-aaaa"},
				"last_error": "exec: export API_KEY=ExecSecret-9vK2", "capacity": map[string]any{}},
			{"node_id": "wkr-1", "role": "worker", "alive": true, "version": "v0.7.12", "zone": "az-1", "internal_url": "https://wkr-1:7002",
				"capacity": map[string]any{"host_cpu_cores": 8, "host_memory_total_mb": 8192, "reserved_cpu": 2, "cpu_budget": 8,
					"sandboxes_active": 3, "supported_runtimes": []string{"docker", "gvisor"}, "privilege_mode": "split"}},
		}})
	case "/v1/cluster/leader":
		if f.single {
			writeFakeJSON(w, http.StatusOK, map[string]string{"leader": ""})
			return
		}
		writeFakeJSON(w, http.StatusOK, map[string]string{"leader": "srv-a"})
	case "/v1/capacity":
		writeFakeJSON(w, http.StatusOK, map[string]any{"host_cpu_cores": 4, "host_memory_total_mb": 4096, "cpu_budget": 4, "sandboxes_active": 1})
	case "/v1/metrics":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, `# HELP aerolvm_image_pull_errors_total AerolVM expvar metric aerolvm_image_pull_errors_total.
# TYPE aerolvm_image_pull_errors_total counter
aerolvm_image_pull_errors_total{key="auth"} 2
aerolvm_image_pull_errors_total{key="https://bob:Pull-Pa55w0rd-7Q@registry.example.com"} 1
aerolvm_create_errors_total{key="exec: export API_KEY=ExecSecret-9vK2"} 1
aerolvm_create_errors_total{key="timeout"} 5
aerolvm_auth_failures_total{key="token",key2="rejected"} 4
aerolvm_api_list_shed_total 7
aerolvm_usage_cpu_seconds_total{owner="acme-OwnerSecret-cccc"} 5
aerolvm_some_gauge{key="TokenInMetric-dddd"} 1
aerolvm_cluster_link_sessions_open 2
aerolvm_cluster_link_sessions_open{key="acme-tenant-gw"} 1
aerolvm_cluster_link_stream_refusals_total{key="sync"} 3
aerolvm_cluster_link_relay_refusals_total{key="dial"} 5
aerolvm_cluster_link_relay_dials_total{key="refused"} 4
aerolvm_cluster_link_entry_refusals_total{key="header"} 2
aerolvm_cluster_link_reports_sent_total{key="full"} 7
aerolvm_cluster_link_local_dials_total 9
aerolvm_cluster_link_session_refusals_total{key="revoked",key2="gw2.acme.internal",key3="gw3.acme.internal"} 1
aerolvm_cluster_link_session_refusals_total{key="role"} 1
aerolvm_cluster_link_session_refusals_total{key="payroll-gw.acme.internal"} 2
aerolvm_link_peer_up{key="payroll-gw.acme.internal"} 1
`)
	default:
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "no route"})
	}
}

// supportKube is the fake kubectl output: an AerolCluster, its pods and
// the namespace's events, with secrets where a careless bundle would copy
// them from.
var supportKube = map[string]string{
	"get aerolclusters.aerolvm.io -n aerolvm -o json": `{"items":[{"metadata":{"name":"prod","namespace":"aerolvm","generation":4,
		"annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"token\":\"AnnotationSecret-8888\"}"}},
		"spec":{"version":"v0.7.13","cell":2,"zones":["us-east-1a","us-east-1b"],"servers":{"count":3},"gateways":{"minReplicas":2,"maxReplicas":4},
			"idKeySecret":{"name":"aerol-id-key"},"edge":{"domain":"sandboxes.example.com"},
			"workerPools":[{"name":"general","runtimes":["gvisor"],"minWorkers":2,"maxWorkers":10,"machine":{"cpu":8,"memoryGiB":32}}]},
		"status":{"observedGeneration":4,"phase":"Degraded","version":"v0.7.12","servers":{"ready":3,"desired":3},"workers":{"ready":1,"desired":2},
			"rollout":{"id":"r-1","state":"Running","target":"v0.7.13"},
			"conditions":[{"type":"Ready","status":"False","reason":"WorkersNotReady","lastTransitionTime":"2026-12-23T10:00:00Z",
				"message":"worker wkr-2 failed: token=ConditionToken-9999"}]}}]}`,
	"get pods -n aerolvm -l app.kubernetes.io/name=aerolvm,app.kubernetes.io/component!=sandbox -o json": `{"items":[{"metadata":{"name":"aerolvm-worker-0","labels":{"app.kubernetes.io/component":"worker"}},
		"spec":{"containers":[{"name":"runtime","image":"registry.example.com/aerolvm:v0.7.13",
			"env":[{"name":"SB_ENABLE_WASM","value":"true"},{"name":"SB_PAT_TOKEN","value":"PodEnvToken-6666"},
				{"name":"SB_NODE_ROLE","value":"PodLevelSecret-77aa"},
				{"name":"SB_HOST_RUNTIMES","value":"docker,s3cr3t.passw0rd"},
				{"name":"AWS_SECRET_ACCESS_KEY","value":"PodAwsSecret-7777"},
				{"name":"SB_FLEET_TOKEN","valueFrom":{"secretKeyRef":{"name":"fleet","key":"token"}}},
				{"name":"SB_LOG_LEVEL","valueFrom":{"configMapKeyRef":{"name":"cfg","key":"level"}}}]}]},
		"status":{"phase":"Running","containerStatuses":[
			{"name":"runtime","ready":false,"restartCount":4,"image":"registry.example.com/aerolvm:v0.7.13",
				"state":{"waiting":{"reason":"ErrImagePull","message":"pull https://bob:Pull-Pa55w0rd-7Q@registry.example.com/app:1 failed"}}},
			{"name":"agent","ready":false,"restartCount":1,"image":"registry.example.com/agent@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"state":{"terminated":{"reason":"Error","exitCode":137,"message":"exec sh -c 'export API_KEY=ExecSecret-9vK2'"}}}]}}]}`,
	"get events -n aerolvm -o json": `{"items":[
		{"type":"Warning","reason":"Failed","count":3,"lastTimestamp":"2026-12-23T10:01:00Z","involvedObject":{"kind":"Pod","name":"aerolvm-worker-0"},
			"message":"Failed to pull image \"registry.example.com/app:1\": https://bob:Pull-Pa55w0rd-7Q@registry.example.com/v2/"},
		{"type":"Warning","reason":"FailedCreate","eventTime":"2026-12-23T10:02:00.000000Z","series":{"count":2,"lastObservedTime":"2026-12-23T10:03:00Z"},
			"involvedObject":{"kind":"AerolCluster","name":"prod"},"message":"webhook said token=EventToken-eyJhbGciOiJIUzI1NiJ9"},
		{"type":"Normal","reason":"Pulled","metadata":{"creationTimestamp":"2026-12-23T09:00:00Z"},"involvedObject":{"kind":"Pod","name":"aerolvm-server-0"},
			"message":"exec sh -c 'curl -u admin:ExecSecret-9vK2'"},
		{"type":"Normal","reason":"Started","count":1,"lastTimestamp":"2026-12-23T10:04:00Z","involvedObject":{"kind":"Pod","name":"acme-payroll-agent-sb"},
			"message":"Started container with token SandboxEventToken-1212"},
		{"type":"Normal","reason":"ScalingReplicaSet","count":1,"lastTimestamp":"2026-12-23T10:05:00Z","involvedObject":{"kind":"StatefulSet","name":"aerolvm-worker"},
			"message":"scaled up"},
		{"type":"Normal","reason":"ScalingReplicaSet","count":1,"lastTimestamp":"2026-12-23T10:06:00Z","involvedObject":{"kind":"Deployment","name":"billing-api"},
			"message":"scaled up"},
		{"type":"Warning","reason":"ghp_R2probeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","count":1,"lastTimestamp":"2026-12-23T10:07:00Z","involvedObject":{"kind":"ConfigMap","name":"payroll-db"},"message":"m"},
		{"type":"Normal","reason":"AcmePayrollMergerQ4","count":1,"lastTimestamp":"2026-12-23T10:08:00Z","involvedObject":{"kind":"Pod","name":"aerolvm-worker-0"},"message":"m"},
		{"type":"Normal","reason":"Synced","count":1,"lastTimestamp":"2026-12-23T10:09:00Z","involvedObject":{"kind":"AcmePayrollJob","name":"q4"},"message":"m"}]}`,
	// The sandbox namespace named as the workers' by mistake: a sandbox pod
	// the selector should have kept out, and an events read that fails.
	"get pods -n workers -l app.kubernetes.io/name=aerolvm,app.kubernetes.io/component!=sandbox -o json": `{"items":[{"metadata":{"name":"acme-payroll-agent-sb",
		"labels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/component":"sandbox"}},
		"spec":{"containers":[{"name":"sandbox","image":"registry.acme.corp/payroll/agent:q4-merger-rc1","env":[{"name":"SB_LOG_LEVEL","value":"debug"}]}]},
		"status":{"phase":"Running","containerStatuses":[{"name":"sandbox","ready":true,"image":"registry.acme.corp/payroll/agent:q4-merger-rc1","state":{"running":{}}}]}}]}`,
	"get events -n workers -o json": supportKubeFail,
}

// supportKubeFail as a fake kubectl output makes that read fail.
const supportKubeFail = "!fail"

// fakeSupportKubectl answers from outputs. A read in a namespace it has no
// output for lists nothing, as kubectl does for a namespace that does not
// exist; anything else fails with a token in kubectl's words.
func fakeSupportKubectl(t *testing.T, outputs map[string]string, contexts *[]string) func(string) func(context.Context, ...string) ([]byte, error) {
	t.Helper()
	return func(kubeContext string) func(context.Context, ...string) ([]byte, error) {
		*contexts = append(*contexts, kubeContext)
		return func(_ context.Context, args ...string) ([]byte, error) {
			out, ok := outputs[strings.Join(args, " ")]
			if ok && out != supportKubeFail {
				return []byte(out), nil
			}
			if ok {
				return nil, fmt.Errorf("kubectl %s: error: Unauthorized (bearer KubeErrToken-eeee)", strings.Join(args, " "))
			}
			if slices.Contains(args, "-n") {
				// As kubectl answers a namespace that does not exist.
				return []byte(`{"apiVersion":"v1","items":[],"kind":"List"}`), nil
			}
			return nil, fmt.Errorf("kubectl %s: error: Unauthorized (bearer KubeErrToken-eeee)", strings.Join(args, " "))
		}
	}
}

// supportSetup is a harness pointed at f, with an env file of planted
// secrets and the fake kubectl.
func supportSetup(t *testing.T, f *supportFake) (*harness, string) {
	t.Helper()
	h := newHarness(t)
	h.env["SB_API_URL"] = f.srv.URL
	h.app.now = func() time.Time { return time.Date(2026, 12, 23, 10, 15, 0, 0, time.UTC) }
	// A user's folder: the path must not reach the bundle.
	dir := filepath.Join(t.TempDir(), "jdoe-acme-payroll")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(dir, "sandboxd.env")
	writeTestFile(t, env, `# sandboxd settings
SB_ENABLE_CLUSTER=true
SB_HOST_RUNTIMES=docker, gvisor ,firecracker
SB_NODE_ROLE=server
SB_RECONCILE_INTERVAL="30s"
SB_WASM_ENGINE=
SB_LOG_LEVEL="Sup3r-Secret-LogLevel!"
SB_SECRET_PROVIDER=correct-horse-battery-staple
SB_TLS_ISSUER=3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e
SB_OPERATOR_VOLUME_SCOPE=`+supportOpScope+`
SB_API_PORT=4111111111111111
SB_RAFT_COMMIT_TIMEOUT=987654321098765432109876543210
SB_CPU_OVERPROVISION_FACTOR=98765432101.98765432101
SB_HOST_CPU_CORES=+5550123456
SB_SHUTDOWN_TIMEOUT=7770123456ns
SB_TOKEN_MAX_TTL=36501d
export SB_PAT_TOKEN=pat-EnvSecret-1111
SB_CREDENTIAL_ENCRYPTION_KEY=base64KeyMaterial+/Secret==
SB_GOSSIP_SECRET_KEY='GossipKey-2222'
SB_PLATFORM_VOLUMES_S3_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENG
SB_MIRROR_UPSTREAMS=https://mirror-user:MirrorPass-3333@mirror.example.com
SB_DNS_API_TOKEN=cf-DnsToken-4444
REGISTRY_PASSWORD=RegistryPass-5555
not a setting line
`)
	var contexts []string
	old := supportKubectl
	supportKubectl = fakeSupportKubectl(t, supportKube, &contexts)
	t.Cleanup(func() { supportKubectl = old })
	return h, env
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// readSupportBundle returns the archive's raw bytes, its whole decompressed tar
// stream (headers and all), and each file by its name inside the folder.
func readSupportBundle(t *testing.T, path string) (raw, stream []byte, files map[string][]byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	stream, err = io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	files = map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(stream))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Mode != 0o600 || hdr.Uname != "" || hdr.Gname != "" {
			t.Fatalf("header %+v: want mode 0600 and no user names", hdr)
		}
		dir, name, _ := strings.Cut(hdr.Name, "/")
		if dir != "aerolvm-support-20261223-101500" {
			t.Fatalf("file %q is outside the bundle's folder", hdr.Name)
		}
		b, _ := io.ReadAll(tr)
		if !json.Valid(b) {
			t.Fatalf("%s is not JSON: %s", name, b)
		}
		files[name] = b
	}
	return raw, stream, files
}

func assertNoPlanted(t *testing.T, where string, b []byte) {
	t.Helper()
	for secret, planted := range supportPlanted {
		if bytes.Contains(b, []byte(secret)) {
			t.Errorf("%s holds %q (planted in %s)", where, secret, planted)
		}
	}
}

// TestSupportBundlePlantedSecrets is the item's core test: secrets planted
// in env values, registry passwords, tokens, keys, and failure paths, and
// none of them in the default bundle's bytes or in what the command
// prints.
func TestSupportBundlePlantedSecrets(t *testing.T) {
	f := newSupportFake(t)
	h, env := supportSetup(t, f)
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	// The worker namespace's reads fail, with a token in kubectl's words.
	code := h.run("support", "bundle", "--yes", "-o", out, "--env-file", env, "--kube-context", "prod-eks", "--worker-namespace", "workers")
	if code != exitOK {
		t.Fatalf("support bundle = %d\n%s", code, h.transcript(code))
	}
	raw, stream, files := readSupportBundle(t, out)
	assertNoPlanted(t, "the archive file", raw)
	assertNoPlanted(t, "the archive's tar stream", stream)
	assertNoPlanted(t, "stdout", []byte(h.stdout.String()))
	assertNoPlanted(t, "stderr", []byte(h.stderr.String()))

	want := []string{"manifest.json", "kubernetes/aerolclusters.json", "kubernetes/events.json", "kubernetes/pods.json", "kubernetes/settings.json",
		"sandboxd/errors.json", "sandboxd/link.json", "sandboxd/nodes.json", "sandboxd/status.json", "settings/env-file.json"}
	var got []string
	for name := range files {
		got = append(got, name)
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("files = %v, want %v", got, want)
	}
	// What the bundle is for is still there.
	for name, wants := range map[string][]string{
		"sandboxd/status.json": {`"server_version": "v0.7.13"`, `"docker": "error"`, `"caddy": "ok"`, `"ready": "not_ready"`, `"leader": "srv-a"`, `"mode": "cluster"`,
			`"api_scheme": "http"`, `"api_host": "loopback"`},
		"sandboxd/nodes.json":  {`"node_id": "srv-a"`, `"node_id": "wkr-1"`, `"v0.7.12": 1`, `"v0.7.13": 1`, `"status": "Ready,Leader"`},
		"sandboxd/errors.json": {`"metric": "aerolvm_image_pull_errors_total"`, `"code": "auth"`, `"code": "other"`, `"code2": "rejected"`, `"metric": "aerolvm_api_list_shed_total"`},
		"sandboxd/link.json": {`"present": true`, `"metric": "aerolvm_cluster_link_sessions_open"`, `"metric": "aerolvm_cluster_link_session_refusals_total"`,
			`"code": "role"`, `"code": "other"`, `"code": "sync"`, `"code": "dial"`, `"code": "refused"`, `"code": "header"`, `"code": "full"`,
			`"metric": "aerolvm_cluster_link_relay_refusals_total"`, `"metric": "aerolvm_cluster_link_relay_dials_total"`, `"metric": "aerolvm_cluster_link_entry_refusals_total"`,
			`"metric": "aerolvm_cluster_link_reports_sent_total"`, `"metric": "aerolvm_cluster_link_local_dials_total"`},
		"settings/env-file.json": {`"source": "env file named by --env-file"`, `"SB_ENABLE_CLUSTER": "true"`, `"SB_HOST_RUNTIMES": "docker,gvisor,firecracker"`,
			`"SB_RECONCILE_INTERVAL": "30s"`, `"SB_WASM_ENGINE": ""`, `"set_not_shown"`, `"SB_LOG_LEVEL"`, `"SB_SECRET_PROVIDER"`, `"SB_TLS_ISSUER"`, `"SB_OPERATOR_VOLUME_SCOPE"`, `"SB_API_PORT"`, `"SB_RAFT_COMMIT_TIMEOUT"`, `"SB_CPU_OVERPROVISION_FACTOR"`, `"SB_HOST_CPU_CORES"`, `"SB_SHUTDOWN_TIMEOUT"`, `"SB_TOKEN_MAX_TTL"`, `"not_on_allowlist": 7`},
		"kubernetes/aerolclusters.json": {`"name": "prod"`, `"phase": "Degraded"`, `"reason": "WorkersNotReady"`, `"target": "v0.7.13"`},
		"kubernetes/pods.json":          {`"reason": "ErrImagePull"`, `"tag": "v0.7.13"`, `"tag": "sha256:0123456789ab"`, `"exit_code": 137`, `"sandbox_pods_left_out": 1`},
		"kubernetes/settings.json":      {`"SB_ENABLE_WASM": "true"`, `"from_reference"`, `"SB_LOG_LEVEL"`, `"set_not_shown"`, `"SB_NODE_ROLE"`, `"SB_HOST_RUNTIMES"`},
		"kubernetes/events.json": {`"reason": "Failed"`, `"reason": "FailedCreate"`, `"object": "AerolCluster/prod"`, `"object": "StatefulSet/aerolvm-worker"`,
			`"time": "2026-12-23T10:03:00Z"`, `"other_objects": 5`, `"reason": "other"`, `"kind": "other"`},
		"manifest.json": {`"included": false`, supportBundleFormat, `"code": "kubectl_failed"`, `"status": "failed"`, `"status": "empty"`,
			`"name": "kubernetes pods workers"`},
	} {
		for _, w := range wants {
			if !strings.Contains(string(files[name]), w) {
				t.Errorf("%s lacks %s:\n%s", name, w, files[name])
			}
		}
	}
	// Free text is counted, not copied.
	var manifest struct {
		FreeText struct {
			Included bool `json:"included"`
			Pieces   int  `json:"pieces"`
		} `json:"free_text"`
		Files []struct {
			Name string `json:"name"`
		} `json:"files"`
	}
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil || manifest.FreeText.Pieces < 8 || len(manifest.Files) != len(files)-1 {
		t.Fatalf("manifest = %+v (%v)", manifest, err)
	}
	// The env file's value-left-out setting and the pod's are named, never
	// their values; non-allowlisted names are not named at all.
	for _, name := range []string{"SB_PAT_TOKEN", "SB_GOSSIP_SECRET_KEY", "AWS_SECRET_ACCESS_KEY", "SB_FLEET_TOKEN", "REGISTRY_PASSWORD", "idKeySecret", "aerol-id-key", "sandboxes.example.com", "registry.example.com", "LabelSecret", "internal_url", "aerolvm_link_peer_up", "registry.acme.corp", "billing-api"} {
		if bytes.Contains(stream, []byte(name)) {
			t.Errorf("the bundle names %q, which is not on any allowlist", name)
		}
	}
	// The API's address: only its scheme and kind of place go in.
	if host := strings.TrimPrefix(f.srv.URL, "http://"); bytes.Contains(stream, []byte(host)) {
		t.Errorf("the bundle holds the API address %s", host)
	}
	if !strings.Contains(h.stderr.String(), "wrote "+out) || !strings.Contains(h.stderr.String(), "warning: no AerolVM pods in namespace workers") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
}

// TestSupportBundleIncludeText: --include-text adds the free text, and the
// text is printed before the question; nothing is on disk until a yes.
func TestSupportBundleIncludeText(t *testing.T) {
	for _, answer := range []string{"y\n", "no\n"} {
		f := newSupportFake(t)
		h, env := supportSetup(t, f)
		out := filepath.Join(t.TempDir(), "bundle.tar.gz")
		asked := false
		typed := strings.NewReader(answer)
		h.app.stdin = readerFunc(func(p []byte) (int, error) {
			if !asked {
				asked = true
				shown := h.stdout.String()
				for _, text := range []string{"EventToken-eyJhbGciOiJIUzI1NiJ9", "Pull-Pa55w0rd-7Q", "ExecSecret-9vK2", "ConditionToken-9999"} {
					if !strings.Contains(shown, text) {
						t.Errorf("the preview did not show %q before the question:\n%s", text, shown)
					}
				}
				if !strings.Contains(shown, "Free text is IN this bundle") {
					t.Errorf("no free-text warning before the question")
				}
				if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the file exists before the answer: %v", err)
				}
				if !strings.Contains(h.stderr.String(), "Write these 11 files to "+out+"? [y/N]") {
					t.Errorf("question = %q", h.stderr.String())
				}
			}
			return typed.Read(p)
		})
		code := h.run("support", "bundle", "--include-text", "-o", out, "--env-file", env, "--kube-context", "prod-eks")
		if !asked {
			t.Fatal("the command never asked")
		}
		if answer == "no\n" {
			if code != exitError || !strings.Contains(h.stderr.String(), "nothing written") {
				t.Fatalf("answer no = %d %q", code, h.stderr.String())
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a no wrote the file: %v", err)
			}
			continue
		}
		if code != exitOK {
			t.Fatalf("answer yes = %d\n%s", code, h.transcript(code))
		}
		_, stream, files := readSupportBundle(t, out)
		for _, text := range []string{"EventToken-eyJhbGciOiJIUzI1NiJ9", "Pull-Pa55w0rd-7Q", "ExecSecret-9vK2", "ConditionToken-9999"} {
			if !bytes.Contains(files["text.json"], []byte(text)) {
				t.Errorf("text.json lacks %q", text)
			}
		}
		// --include-text adds free text only: settings and records stay
		// on their allowlists.
		for _, secret := range []string{"pat-EnvSecret-1111", "PodEnvToken-6666", "Sup3r-Secret-LogLevel", "AnnotationSecret-8888", "LabelSecret-aaaa", "OwnerSecret-cccc", agenttoolstest.Token} {
			if bytes.Contains(stream, []byte(secret)) {
				t.Errorf("--include-text let %q in", secret)
			}
		}
		if !bytes.Contains(files["manifest.json"], []byte(`"included": true`)) {
			t.Errorf("manifest = %s", files["manifest.json"])
		}
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// TestSupportBundleSameNodesAsGetNodes: the bundle lists the nodes and
// versions `aerolvm get nodes` reports, and on a single node the name `top
// nodes` uses and the version `version --server` prints.
func TestSupportBundleSameNodesAsGetNodes(t *testing.T) {
	h, _ := standardFleet(t)
	h.app.now = func() time.Time { return time.Date(2026, 12, 23, 10, 15, 0, 0, time.UTC) }
	if code := h.run("get", "nodes", "-o", "json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	var list struct {
		Nodes []struct {
			NodeID  string `json:"node_id"`
			Version string `json:"version"`
		} `json:"nodes"`
	}
	h.jsonOut(&list)
	reported := map[string]string{}
	for _, n := range list.Nodes {
		reported[n.NodeID] = n.Version
	}
	if len(reported) != 4 {
		t.Fatalf("get nodes = %v", reported)
	}
	out := filepath.Join(t.TempDir(), "b.tar.gz")
	if code := h.run("support", "bundle", "--yes", "-o", out, "--env-file", filepath.Join(t.TempDir(), "none.env")); code != exitOK {
		t.Fatalf("bundle = %d %s", code, h.stderr.String())
	}
	_, _, files := readSupportBundle(t, out)
	bundled := supportNodesIn(t, files)
	if fmt.Sprint(bundled) != fmt.Sprint(reported) {
		t.Fatalf("bundle nodes %v, get nodes %v", bundled, reported)
	}
	// A named --env-file that is missing is a failed read, not a skip.
	if !strings.Contains(string(files["manifest.json"]), `"code": "not_found"`) {
		t.Fatalf("manifest = %s", files["manifest.json"])
	}

	// A single node.
	f := newSupportFake(t)
	f.single = true
	hs, _ := supportSetup(t, f)
	if code := hs.run("top", "nodes", "-o", "json"); code != exitOK {
		t.Fatal(hs.stderr.String())
	}
	var top struct {
		Nodes []struct {
			Node string `json:"node_id"`
		} `json:"nodes"`
	}
	hs.jsonOut(&top)
	if code := hs.run("version", "--server", "--json"); code != exitOK {
		t.Fatal(hs.stderr.String())
	}
	var ver struct {
		Server string `json:"server"`
	}
	hs.jsonOut(&ver)
	out = filepath.Join(t.TempDir(), "single.tar.gz")
	if code := hs.run("support", "bundle", "--yes", "-o", out); code != exitOK {
		t.Fatalf("single bundle = %d %s", code, hs.stderr.String())
	}
	_, _, files = readSupportBundle(t, out)
	// One node, as `top nodes` shows, with the version `version --server`
	// reports. `top nodes` names it by the API's host, an address, so the
	// bundle calls it single-node.
	bundled = supportNodesIn(t, files)
	if len(top.Nodes) != 1 || fmt.Sprint(bundled) != fmt.Sprint(map[string]string{supportSingleNode: ver.Server}) {
		t.Fatalf("single bundle nodes %v, top %v, version %q", bundled, top, ver.Server)
	}
	if host := strings.TrimPrefix(f.srv.URL, "http://"); strings.Contains(string(files["sandboxd/nodes.json"]), strings.Split(host, ":")[0]) {
		t.Fatalf("nodes.json holds the API host: %s", files["sandboxd/nodes.json"])
	}
	if !strings.Contains(string(files["sandboxd/status.json"]), `"mode": "single"`) {
		t.Fatalf("status = %s", files["sandboxd/status.json"])
	}
	// No --kube-context: Kubernetes is skipped, and so is a missing default
	// env file.
	if m := string(files["manifest.json"]); !strings.Contains(m, "no --kube-context given") || strings.Contains(m, "kubernetes/") {
		t.Fatalf("manifest = %s", m)
	}
}

func supportNodesIn(t *testing.T, files map[string][]byte) map[string]string {
	t.Helper()
	var nodes struct {
		Nodes []struct {
			NodeID  string `json:"node_id"`
			Version string `json:"version"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(files["sandboxd/nodes.json"], &nodes); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, n := range nodes.Nodes {
		out[n.NodeID] = n.Version
	}
	return out
}

// TestSupportBundleFailurePaths: failed reads keep their code and drop
// their words; a bundle that can read nothing says so and writes nothing.
func TestSupportBundleFailurePaths(t *testing.T) {
	// sandboxd answers 500s with a secret in the message.
	f := newSupportFake(t)
	f.single = true
	f.failing["/v1/capacity"], f.failing["/v1/metrics"] = true, true
	h, env := supportSetup(t, f)
	out := filepath.Join(t.TempDir(), "b.tar.gz")
	if code := h.run("support", "bundle", "--yes", "-o", out, "--env-file", env, "--kube-context", "none-there"); code != exitOK {
		t.Fatalf("bundle = %d %s", code, h.stderr.String())
	}
	raw, stream, files := readSupportBundle(t, out)
	assertNoPlanted(t, "the archive file", raw)
	assertNoPlanted(t, "the tar stream", stream)
	assertNoPlanted(t, "stderr", []byte(h.stderr.String()))
	if m := string(files["manifest.json"]); !strings.Contains(m, `"code": "other"`) || !strings.Contains(m, `"http_status": 500`) {
		t.Fatalf("manifest = %s", m)
	}
	if _, ok := files["sandboxd/errors.json"]; ok {
		t.Fatal("a failed metrics read still wrote errors.json")
	}
	if !strings.Contains(string(files["sandboxd/nodes.json"]), `"node_id": "single-node"`) {
		t.Fatalf("nodes = %s", files["sandboxd/nodes.json"])
	}
	if !strings.Contains(h.stderr.String(), "warning: could not read sandboxd /v1/metrics (other)") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}

	// The member and leader reads fail, /ready drops the connection and the
	// named env file is missing: each is named by its code, there is no
	// nodes.json (a guessed node list would disagree with `get nodes`), and
	// the other reads still land.
	f4 := newSupportFake(t)
	f4.failing["/v1/cluster/members"], f4.failing["/v1/cluster/leader"] = true, true
	f4.dropped["/ready"] = true
	h4, _ := supportSetup(t, f4)
	out4 := filepath.Join(t.TempDir(), "members.tar.gz")
	if code := h4.run("support", "bundle", "--yes", "-o", out4, "--env-file", filepath.Join(t.TempDir(), "gone.env")); code != exitOK {
		t.Fatalf("members failing = %d %s", code, h4.stderr.String())
	}
	for _, want := range []string{"could not read sandboxd /ready (unreachable)", "could not read env file (not_found)"} {
		if !strings.Contains(h4.stderr.String(), want) {
			t.Fatalf("stderr lacks %q: %q", want, h4.stderr.String())
		}
	}
	raw, stream, files = readSupportBundle(t, out4)
	assertNoPlanted(t, "the archive file", raw)
	assertNoPlanted(t, "the tar stream", stream)
	assertNoPlanted(t, "stderr", []byte(h4.stderr.String()))
	if _, ok := files["sandboxd/nodes.json"]; ok {
		t.Fatal("nodes.json written without a member list")
	}
	if _, ok := files["sandboxd/errors.json"]; !ok {
		t.Fatalf("a failed member read stopped the metrics read: %v", files)
	}
	for _, path := range []string{"/v1/cluster/members", "/v1/cluster/leader"} {
		if !strings.Contains(h4.stderr.String(), "could not read sandboxd "+path+" (other)") {
			t.Fatalf("stderr = %q", h4.stderr.String())
		}
	}

	// sandboxd unreachable and nothing else to read: a clear error.
	f2 := newSupportFake(t)
	h2, _ := supportSetup(t, f2)
	f2.srv.Close()
	out2 := filepath.Join(t.TempDir(), "none.tar.gz")
	if code := h2.run("support", "bundle", "--yes", "-o", out2, "--env-file", filepath.Join(t.TempDir(), "gone.env")); code != exitError {
		t.Fatalf("unreachable = %d", code)
	}
	if e := h2.stderr.String(); !strings.Contains(e, "nothing to put in a support bundle") || !strings.Contains(e, "sandboxd /health (unreachable)") || !strings.Contains(e, "--kube-context") {
		t.Fatalf("stderr = %q", e)
	}
	if _, err := os.Stat(out2); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a bundle with nothing in it was written")
	}
	// Unreachable sandboxd, but Kubernetes reads: the bundle is still made.
	out3 := filepath.Join(t.TempDir(), "kube.tar.gz")
	if code := h2.run("support", "bundle", "--yes", "-o", out3, "--kube-context", "prod-eks"); code != exitOK {
		t.Fatalf("kube only = %d %s", code, h2.stderr.String())
	}
	_, _, files = readSupportBundle(t, out3)
	if _, ok := files["kubernetes/events.json"]; !ok {
		t.Fatalf("files = %v", files)
	}

	// No token: the login error itself, which names what to set.
	h3 := newHarness(t)
	h3.env["SB_PAT_TOKEN"] = ""
	t.Setenv("SB_PAT_TOKEN", "")
	if code := h3.run("support", "bundle", "--yes", "-o", filepath.Join(t.TempDir(), "x.tar.gz"), "--env-file", filepath.Join(t.TempDir(), "gone.env")); code != exitError {
		t.Fatalf("no login = %d %s", code, h3.stderr.String())
	}
	if e := h3.stderr.String(); strings.Contains(e, "nothing to put") || !strings.Contains(e, "SB_PAT_TOKEN") {
		t.Fatalf("no login should name the login problem: %q", e)
	}

	// An env file only root can read is named as such (root reads it, so
	// the check runs as a normal user only).
	if os.Geteuid() > 0 {
		locked := filepath.Join(t.TempDir(), "locked.env")
		writeTestFile(t, locked, "SB_LOG_LEVEL=info\n")
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		g := &supportGather{a: h3.app, o: supportOptions{envFile: locked, envFileSet: true}}
		g.readEnvFile()
		if len(g.sources) != 1 || g.sources[0].Code != "permission_denied" {
			t.Fatalf("sources = %+v", g.sources)
		}
	}
}

// TestSupportBundleConfirmAndOutput pins the rules around writing.
func TestSupportBundleConfirmAndOutput(t *testing.T) {
	f := newSupportFake(t)
	h, env := supportSetup(t, f)
	dir := t.TempDir()
	out := filepath.Join(dir, "b.tar.gz")

	// No terminal and no --yes: the preview, then a usage error; no file.
	h.app.stdinIsTTY = false
	if code := h.run("support", "bundle", "-o", out, "--env-file", env); code != exitUsage {
		t.Fatalf("no tty = %d", code)
	}
	if !strings.Contains(h.stdout.String(), "=== sandboxd/nodes.json") || !strings.Contains(h.stderr.String(), "run again with --yes") {
		t.Fatalf("no tty transcript:\n%s", h.transcript(exitUsage))
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written without a yes")
	}

	// --json: the content as one JSON object, then the file.
	if code := h.run("support", "bundle", "--json", "--yes", "-o", out, "--env-file", env); code != exitOK {
		t.Fatalf("--json = %d %s", code, h.stderr.String())
	}
	var preview struct {
		Output string                     `json:"output"`
		Files  map[string]json.RawMessage `json:"files"`
	}
	h.jsonOut(&preview)
	if preview.Output != out || len(preview.Files) != 6 || preview.Files["settings/env-file.json"] == nil {
		t.Fatalf("--json preview = %s", h.stdout.String())
	}
	// The file is never replaced.
	before, _ := os.ReadFile(out)
	if code := h.run("support", "bundle", "--yes", "-o", out, "--env-file", env); code != exitUsage || !strings.Contains(h.stderr.String(), "already exists") {
		t.Fatalf("existing = %d %q", code, h.stderr.String())
	}
	if after, _ := os.ReadFile(out); !bytes.Equal(before, after) {
		t.Fatal("the existing file changed")
	}
	// A file that cannot be written leaves nothing behind.
	bad := filepath.Join(dir, "missing-dir", "b.tar.gz")
	if code := h.run("support", "bundle", "--yes", "-o", bad, "--env-file", env); code != exitError || !strings.Contains(h.stderr.String(), "writing "+bad) {
		t.Fatalf("unwritable = %d %q", code, h.stderr.String())
	}
	// The default name is the time, in the current folder.
	t.Chdir(dir)
	if code := h.run("support", "bundle", "--yes", "--env-file", env); code != exitOK {
		t.Fatalf("default name = %d %s", code, h.stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "aerolvm-support-20261223-101500.tar.gz")); err != nil {
		t.Fatal(err)
	}
	// Usage.
	for _, args := range [][]string{{"support"}, {"support", "pack"}, {"support", "bundle", "extra"}, {"support", "bundle", "--nope"}} {
		if code := h.run(args...); code != exitUsage {
			t.Fatalf("%v = %d", args, code)
		}
	}
}

// TestSupportBundleKubectlCodes: kubectl's failures are named by code.
func TestSupportBundleKubectlCodes(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("start: %w", exec.ErrNotFound), "kubectl_not_found"},
		{errors.New(`kubectl get aerolclusters: error: the server doesn't have a resource type "aerolclusters"`), "no_operator"},
		{errors.New("kubectl get pods: Unauthorized"), "kubectl_failed"},
	} {
		if got := kubectlCode(tc.err); got != tc.want {
			t.Errorf("kubectlCode(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	// Output kubectl sends that is not JSON is a failed read.
	f := newSupportFake(t)
	h, _ := supportSetup(t, f)
	var contexts []string
	supportKubectl = fakeSupportKubectl(t, map[string]string{
		"get aerolclusters.aerolvm.io -n aerolvm -o json":                                                    "not json",
		"get pods -n aerolvm -l app.kubernetes.io/name=aerolvm,app.kubernetes.io/component!=sandbox -o json": "not json",
		"get events -n aerolvm -o json":                                                                      "not json",
	}, &contexts)
	out := filepath.Join(t.TempDir(), "b.tar.gz")
	if code := h.run("support", "bundle", "--yes", "-o", out, "--kube-context", "c1", "--namespace", "aerolvm", "--worker-namespace", "aerolvm"); code != exitOK {
		t.Fatalf("bundle = %d %s", code, h.stderr.String())
	}
	_, _, files := readSupportBundle(t, out)
	if m := string(files["manifest.json"]); strings.Count(m, `"code": "unreadable"`) != 3 || strings.Contains(m, "kubernetes/") {
		t.Fatalf("manifest = %s", m)
	}
	if len(contexts) != 1 || contexts[0] != "c1" {
		t.Fatalf("kube contexts = %v", contexts)
	}
}

// TestKubectlRunner runs a fake kubectl from PATH: the context flag comes
// first, and a failure carries kubectl's stderr.
func TestKubectlRunner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for kubectl")
	}
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "kubectl"), "#!/bin/sh\nif [ \"$3\" = fail ]; then echo \"no access\" >&2; exit 1; fi\necho \"$@\"\n")
	if err := os.Chmod(filepath.Join(dir, "kubectl"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	out, err := kubectlRunner("prod")(context.Background(), "get", "pods")
	if err != nil || strings.TrimSpace(string(out)) != "--context prod get pods" {
		t.Fatalf("out = %q, %v", out, err)
	}
	out, err = kubectlRunner("")(context.Background(), "get", "x", "fail")
	if err == nil || !strings.Contains(err.Error(), "kubectl get x fail: no access") || out != nil {
		t.Fatalf("failure = %q, %v", out, err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := kubectlRunner("")(context.Background(), "get"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("missing kubectl = %v", err)
	}
}

func TestSupportShapes(t *testing.T) {
	engine := supportSettings["SB_CONTAINER_ENGINE"]
	runtimes := supportSettings["SB_HOST_RUNTIMES"]
	for _, tc := range []struct {
		rule  settingRule
		value string
		want  string
		ok    bool
	}{
		{isBool, "TRUE", "TRUE", true},
		{isBool, " yes ", "yes", true},
		{isBool, "hunter2", "", false},
		// Numbers and times: what sandboxd's own parser takes, and only the
		// digits the setting needs. A card or account number is neither.
		{isCount, "-12", "-12", true},
		{isCount, "999999", "999999", true},
		{isCount, "1234567", "", false},
		{isCount, "+98765432101", "", false},
		{isCount, "4111111111111111", "", false},
		{isCount, "12a", "", false},
		{isCount, "1e5", "", false},
		{isCount, "0x10", "", false},
		{isSize, "25165824", "25165824", true},
		{isSize, "4194304", "4194304", true},
		{isSize, "123456789", "", false},
		{isBytes, "10737418240", "10737418240", true},
		{isBytes, "1234567890123", "", false},
		{isPort, "21212", "21212", true},
		{isPort, "65535", "65535", true},
		{isPort, "0", "", false},
		{isPort, "65536", "", false},
		{isPort, "0000065535", "", false},
		{isPort, "4111111111111111", "", false},
		{isDuration, "8760h", "8760h", true},
		{isDuration, "999999s", "999999s", true},
		{isDuration, "1234567s", "", false},
		{isDuration, "98765432101ns", "", false},
		{isFloat, "1.5", "1.5", true},
		{isFloat, "0.85", "0.85", true},
		{isFloat, "1e9", "", false},
		{isFloat, "0x1p4", "", false},
		{isFloat, "NaN", "", false},
		{isFloat, "98765432101.98765432101", "", false},
		{isDuration, "1h30m", "1h30m", true},
		{isDuration, "0", "0", true},
		{isDuration, "7d", "", false},
		{isDuration, "45", "", false},
		{isDuration, "1E5s", "", false},
		{isDuration, "987654321098765432109876543210", "", false},
		{isDuration, "4111111111111111ns", "", false},
		{isDuration, "soon", "", false},
		{isTTL, "90d", "90d", true},
		{isTTL, "720h", "720h", true},
		{isTTL, "0d", "", false},
		{isTTL, "-1h", "", false},
		{isTTL, "4111111111111111d", "", false},
		{isTTL, "36500d", "36500d", true},
		{isTTL, "36501d", "", false},
		{isTTL, "876000h", "876000h", true},
		{isTTL, "8760000h", "", false},
		{engine, " Containerd ", "Containerd", true},
		{engine, "https://user:pw@host", "", false},
		{engine, "Pa55-Word", "", false},
		// Lower-case secrets are not values of the setting either.
		{engine, "3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e", "", false},
		{engine, "correct-horse-battery-staple", "", false},
		{runtimes, "docker, gVisor", "docker,gVisor", true},
		{runtimes, "docker,s3cr3t.passw0rd", "", false},
		{runtimes, strings.Repeat("docker,", 7) + "docker", "", false},
		{isSet, "op-e6bf2aff09637764", "", false},
		{settingRule{kind: settingKind(99)}, "x", "", false},
	} {
		got, ok := settingValue(tc.rule, tc.value)
		if got != tc.want || ok != tc.ok {
			t.Errorf("settingValue(%+v, %q) = %q, %v; want %q, %v", tc.rule, tc.value, got, ok, tc.want, tc.ok)
		}
	}
	// No allowlisted setting may take any value: each is a bool, a number,
	// a duration, one of a fixed set, or recorded as set only.
	// A number or a time holds only the digits its setting needs: 12 (an
	// account id fits) only on a byte limit.
	for name, rule := range supportSettings {
		if (rule.kind == settingEnum || rule.kind == settingList) && len(rule.values) == 0 {
			t.Errorf("%s is an enum with no values", name)
		}
		numeric := rule.kind == settingInt || rule.kind == settingPort || rule.kind == settingDuration || rule.kind == settingTTL
		if numeric && (rule.digits < 1 || rule.digits > 8 && !strings.HasSuffix(name, "_BYTES")) {
			t.Errorf("%s takes %d digits; only a byte limit may take more than 8", name, rule.digits)
		}
	}
	for image, want := range map[string]string{
		"registry.example.com/aerolvm:v0.7.13":    "v0.7.13",
		"localhost:5000/aerolvm":                  "",
		"aerolvm@sha256:0123456789abcdef0123":     "sha256:0123456789ab",
		"aerolvm@sha256:nothex":                   "",
		"https://bob:pw@registry.example.com/app": "",
		"app:Tag With Space":                      "",
	} {
		if got := imageTag(image); got != want {
			t.Errorf("imageTag(%q) = %q, want %q", image, got, want)
		}
	}
	for in, want := range map[string]string{
		"https://user:pw@api.example.com:21212/v1?x=y":      "https other",
		"http://127.0.0.1:21212":                            "http loopback",
		"http://[::1]:21212":                                "http loopback",
		"http://localhost:21212":                            "http loopback",
		"https://aerolvm.aerolvm-system.svc:21212":          "https in-cluster",
		"https://aerolvm.aerolvm-system.svc.cluster.local.": "https in-cluster",
		"unix://10.1.2.3:21212":                             "other other",
		"not a url":                                         " ",
		"%zz":                                               " ",
	} {
		scheme, place := supportAPIPlace(in)
		if got := scheme + " " + place; got != want {
			t.Errorf("supportAPIPlace(%q) = %q, want %q", in, got, want)
		}
	}
	if supportCode("bad_role") != "bad_role" || supportCode("Bad Role") != "other" {
		t.Fatal("supportCode")
	}
	// Prometheus label edge cases: escapes, a broken block, no value.
	counts, link := supportParseMetrics([]byte(`aerolvm_create_errors_total{key="a\"b\\c\nd"} 1
aerolvm_create_errors_total{key="timeout", key2="x"} 2
aerolvm_create_errors_total{key=timeout} 3
aerolvm_create_errors_total{key="unterminated} 4
aerolvm_create_errors_total{key="ok"}
aerolvm_create_errors_total{key="ok"} NaNx
{key="x"} 1
aerolvm_cluster_link_redials_total 3
aerolvm_cluster_link_rtt_seconds{key="orch-1"} 0.04
aerolvm_cluster_link_rtt_seconds{key="orch-2"} 0.12
aerolvm_cluster_link_rtt_seconds{key="orch-3"} 0.07
aerolvm_cluster_link_session_refusals_total{key="role"} 1
aerolvm_cluster_link_session_refusals_total{key="payroll-gw.acme.internal"} 2
aerolvm_link_peer_up{key="up"} 1
`))
	if fmt.Sprint(counts) != "[{aerolvm_create_errors_total other  1} {aerolvm_create_errors_total timeout x 2}]" {
		t.Fatalf("counts = %v", counts)
	}
	// Link families by exact name, label values from their own lists: a
	// host name is "other", and a family under the old prefix is not read.
	// A time keeps the largest value (the slowest server), not the sum.
	if fmt.Sprint(link) != "[{aerolvm_cluster_link_redials_total   3} {aerolvm_cluster_link_rtt_seconds other  0.12} {aerolvm_cluster_link_session_refusals_total other  2} {aerolvm_cluster_link_session_refusals_total role  1}]" {
		t.Fatalf("link = %v", link)
	}
}

// TestSupportAllowlistNamesExist keeps the allowlists honest: every setting
// is one sandboxd reads, and every metric family one it exports. A typo
// would otherwise drop a setting from every bundle without anyone seeing.
func TestSupportAllowlistNamesExist(t *testing.T) {
	read := func(root string) string {
		var b strings.Builder
		err := filepath.WalkDir(filepath.Join(repoRoot, root), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			b.Write(src)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	// sandboxd's config reads the runtime offer's names through
	// pkg/runtimeoffer.
	config := read("internal/config") + read("pkg/runtimeoffer")
	for name := range supportSettings {
		if !strings.Contains(config, `"`+name+`"`) {
			t.Errorf("setting %s is on the allowlist but sandboxd does not read it", name)
		}
	}
	server := read("pkg") + read("internal")
	for name := range supportErrorFamilies {
		if !strings.Contains(server, `"`+name+`"`) {
			t.Errorf("metric %s is on the allowlist but sandboxd does not export it", name)
		}
	}
	// TestSupportGuardsReadTheCode checks the link counter names both ways;
	// here, each label value is one sandboxd writes.
	for name, values := range supportLinkFamilies {
		for _, v := range values {
			if !strings.Contains(server, `"`+v+`"`) {
				t.Errorf("link metric %s lists label value %q, which sandboxd never writes", name, v)
			}
		}
	}
	// An enum's values are words sandboxd's code compares against.
	for name, rule := range supportSettings {
		for _, v := range rule.values {
			if !strings.Contains(server, `"`+v+`"`) {
				t.Errorf("setting %s lists value %q, which sandboxd's code never names", name, v)
			}
		}
	}
	// The docs page lists exactly what goes in. Its settings list holds
	// every setting whose value can go in and no other (not the presence-
	// only ones), its summary gives the count, and its counter counts are
	// the lists' sizes.
	page, err := os.ReadFile(filepath.Join(repoRoot, "docs/src/content/docs/support-bundle.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)<summary>The (\d+) settings whose values can go in</summary>(.*?)</details>`).FindSubmatch(page)
	if block == nil {
		t.Fatal("the support bundle docs have no settings list")
	}
	var listed, want []string
	for _, m := range regexp.MustCompile("`(SB_[A-Z0-9_]+)`").FindAllSubmatch(block[2], -1) {
		listed = append(listed, string(m[1]))
	}
	for name, rule := range supportSettings {
		if rule.kind != settingPresence {
			want = append(want, name)
		}
	}
	sort.Strings(listed)
	sort.Strings(want)
	if !slices.Equal(listed, want) {
		t.Errorf("the docs' settings list differs from the allowlist:\n docs %v\n code %v", listed, want)
	}
	if string(block[1]) != strconv.Itoa(len(listed)) {
		t.Errorf("the docs' summary says %s settings; its list has %d", block[1], len(listed))
	}
	for _, c := range []string{fmt.Sprintf("%d fixed counters, on the node", len(supportErrorFamilies)), fmt.Sprintf("%d fixed counters", len(supportLinkFamilies)),
		fmt.Sprintf("at most %d for a count, %d for a size in MiB or GiB or a PID limit, and %d for a byte limit", isCount.digits, isSize.digits, isBytes.digits),
		fmt.Sprintf("a time of at most %d digits", isDuration.digits)} {
		if !bytes.Contains(page, []byte(c)) {
			t.Errorf("the support bundle docs do not say %q", c)
		}
	}
}

// TestSupportLimitsAndOrder: a big cluster's bundle keeps at most 300 pods
// and 200 events, and its lists come out in a fixed order, so two bundles
// of the same cluster compare line by line.
func TestSupportLimitsAndOrder(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"items":[`)
	for i := range supportMaxPods + 5 {
		if i > 0 {
			b.WriteString(",")
		}
		// Newest name first, so the sort has work to do; one container has
		// no env, the other one allowlisted setting.
		fmt.Fprintf(&b, `{"metadata":{"name":"p-%03d"},"spec":{"containers":[{"name":"plain"},`+
			`{"name":"sandboxd","env":[{"name":"SB_PRIVILEGE_MODE","value":"split"}]}]}}`, supportMaxPods+5-i)
	}
	b.WriteString(`]}`)
	var list supportPodList
	if err := json.Unmarshal([]byte(b.String()), &list); err != nil {
		t.Fatal(err)
	}
	g := &supportGather{}
	pods, sets, sandboxes := g.kubePods("aerolvm", list)
	if len(pods) != supportMaxPods || len(sets) != supportMaxPods || sandboxes != 0 {
		t.Fatalf("pods, settings, sandboxes = %d, %d, %d; want %d, %d, 0", len(pods), len(sets), sandboxes, supportMaxPods, supportMaxPods)
	}
	if pods[0]["name"] != "p-001" || sets[0].Settings["SB_PRIVILEGE_MODE"] != "split" {
		t.Fatalf("first pod = %v, settings = %v", pods[0], sets[0].Settings)
	}

	var events []map[string]any
	for i := range supportMaxEvents + 10 {
		events = append(events, map[string]any{"time": fmt.Sprintf("2026-12-23T10:%02d:%02dZ", i/60, i%60), "type": "Warning",
			"reason": []string{"Failed", "BackOff"}[i%2], "object": "Pod/p", "count": int32(1)})
	}
	sum := supportEventSummary(events)
	recent, byReason := sum["recent"].([]map[string]any), sum["by_reason"].([]map[string]any)
	if len(recent) != supportMaxEvents || recent[0]["time"] != "2026-12-23T10:03:29Z" {
		t.Fatalf("recent = %d, newest %v", len(recent), recent[0]["time"])
	}
	// Equal counts sort by reason.
	if len(byReason) != 2 || byReason[0]["reason"] != "BackOff" || byReason[0]["count"] != int32(105) {
		t.Fatalf("by_reason = %v", byReason)
	}

	// The same metric and code split by a second label sorts by it.
	counts, _ := supportParseMetrics([]byte("aerolvm_create_errors_total{key=\"timeout\",key2=\"wasm\"} 1\n" +
		"aerolvm_create_errors_total{key=\"timeout\",key2=\"docker\"} 2\n"))
	if len(counts) != 2 || counts[0].Code2 != "docker" || counts[1].Code2 != "wasm" {
		t.Fatalf("counts = %+v", counts)
	}

	// Blank text is not a piece of free text.
	g.addText("sandboxd /health", "docker", "  ")
	if g.textSeen != 0 {
		t.Fatalf("blank text counted: %d", g.textSeen)
	}
}

// failAfter takes n bytes, then fails every write.
type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if len(p) > f.n {
		k := f.n
		f.n = 0
		return k, errors.New("no space left on device")
	}
	f.n -= len(p)
	return len(p), nil
}

// TestSupportArchiveWriteFails: a write that fails at any point fails the
// bundle, and writeSupportBundle leaves no half-written file behind.
func TestSupportArchiveWriteFails(t *testing.T) {
	created := time.Date(2026, 12, 23, 10, 15, 0, 0, time.UTC)
	small := []supportFile{{name: "manifest.json", data: []byte(`{}`)}}
	// Bytes that do not compress, so gzip writes while the file goes in.
	big := make([]byte, 1<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	// gzip's own header is 10 bytes; the first compressed byte after it
	// fails.
	for name, files := range map[string][]supportFile{
		"a header":   small,
		"a file":     {{name: "big.json", data: big}},
		"the footer": small,
	} {
		after := 10
		if name == "a header" {
			after = 0
		}
		if err := writeSupportArchive(&failAfter{n: after}, "b", created, files); err == nil {
			t.Errorf("%s: a failed write did not fail the archive", name)
		}
	}

	// A header tar cannot write fails once the file is open: the file goes.
	path := filepath.Join(t.TempDir(), "b.tar.gz")
	if _, _, err := writeSupportBundle(path, "b", created, []supportFile{{name: "bad\x00name", data: []byte("x")}}); err == nil {
		t.Fatal("a header tar cannot write did not fail")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed bundle left %s behind: %v", path, err)
	}
}

// TestAPIRequestFails: apiRequest's own failures, before the request is
// sent and while its answer is read, come back as errors.
func TestAPIRequestFails(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := &commonFlags{}
	if _, _, err := h.app.apiRequest(ctx, c, connection{apiURL: h.fake.URL}, http.MethodPost, "/x", make(chan int)); err == nil {
		t.Error("a body JSON cannot hold did not fail")
	}
	if _, _, err := h.app.apiRequest(ctx, c, connection{apiURL: "http://bad host"}, http.MethodGet, "/x", nil); err == nil {
		t.Error("a URL that does not parse did not fail")
	}
	// The answer promises 100 bytes and sends 5.
	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
	}))
	t.Cleanup(short.Close)
	if _, _, err := h.app.apiRequest(ctx, c, connection{apiURL: short.URL}, http.MethodGet, "/x", nil); err == nil {
		t.Error("an answer cut short did not fail")
	}
}

// supportSourceNamed is the manifest's record of one read.
func supportSourceNamed(t *testing.T, files map[string][]byte, name string) supportSource {
	t.Helper()
	var m struct {
		Sources []supportSource `json:"sources"`
	}
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	for _, s := range m.Sources {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("the manifest has no read named %q:\n%s", name, files["manifest.json"])
	return supportSource{}
}

// TestSupportBundleEKSNamespaces: the documented EKS install keeps its
// servers in aerolvm-system and its workers in aerolvm-workers, the
// chart's default. kubectl lists nothing, with no error, in a namespace
// that does not exist, so the bundle finds the install by its AerolCluster,
// reads the chart's worker namespace, and says so on screen and in the
// manifest when it finds no AerolCluster or no pod.
func TestSupportBundleEKSNamespaces(t *testing.T) {
	cluster := strings.Replace(supportKube["get aerolclusters.aerolvm.io -n aerolvm -o json"], `"namespace":"aerolvm"`, `"namespace":"aerolvm-system"`, 1)
	pods := func(ns string) string { return "get pods -n " + ns + " -l " + supportPodSelector + " -o json" }
	eks := map[string]string{
		"get aerolclusters.aerolvm.io -A -o json":                cluster,
		"get aerolclusters.aerolvm.io -n aerolvm-system -o json": cluster,
		pods("aerolvm-system"):                                   `{"items":[{"metadata":{"name":"aerolvm-server-0","labels":{"app.kubernetes.io/component":"server"}},"status":{"phase":"Running"}}]}`,
		pods("aerolvm-workers"): `{"items":[{"metadata":{"name":"aerolvm-worker-7","labels":{"app.kubernetes.io/component":"worker"}},
			"status":{"phase":"Running","containerStatuses":[{"name":"sandboxd","restartCount":42,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`,
		"get events -n aerolvm-workers -o json": `{"items":[{"type":"Warning","reason":"BackOff","count":9,"lastTimestamp":"2026-12-23T10:05:00Z",
			"involvedObject":{"kind":"Pod","name":"aerolvm-worker-7"},"message":"Back-off restarting failed container"}]}`,
	}
	without := func(key string) map[string]string {
		m := map[string]string{}
		for k, v := range eks {
			if k != key {
				m[k] = v
			}
		}
		return m
	}
	bundle := func(t *testing.T, outputs map[string]string, args ...string) (string, map[string][]byte) {
		t.Helper()
		f := newSupportFake(t)
		h, env := supportSetup(t, f)
		var contexts []string
		supportKubectl = fakeSupportKubectl(t, outputs, &contexts)
		out := filepath.Join(t.TempDir(), "b.tar.gz")
		all := append([]string{"support", "bundle", "--yes", "-o", out, "--env-file", env, "--kube-context", "my-eks"}, args...)
		if code := h.run(all...); code != exitOK {
			t.Fatalf("bundle = %d\n%s", code, h.transcript(code))
		}
		_, stream, files := readSupportBundle(t, out)
		assertNoPlanted(t, "the tar stream", stream)
		assertNoPlanted(t, "stdout", []byte(h.stdout.String()))
		assertNoPlanted(t, "stderr", []byte(h.stderr.String()))
		return h.stderr.String(), files
	}
	found := func(t *testing.T, files map[string][]byte) {
		t.Helper()
		for name, wants := range map[string][]string{
			"kubernetes/aerolclusters.json": {`"name": "prod"`, `"namespace": "aerolvm-system"`},
			"kubernetes/pods.json":          {`"name": "aerolvm-server-0"`, `"name": "aerolvm-worker-7"`, `"reason": "CrashLoopBackOff"`, `"restarts": 42`},
			"kubernetes/events.json":        {`"reason": "BackOff"`, `"object": "Pod/aerolvm-worker-7"`},
		} {
			for _, w := range wants {
				if !strings.Contains(string(files[name]), w) {
					t.Errorf("%s lacks %s:\n%s", name, w, files[name])
				}
			}
		}
	}

	t.Run("the docs' example finds the install by its AerolCluster", func(t *testing.T) {
		stderr, files := bundle(t, eks)
		found(t, files)
		if s := supportSourceNamed(t, files, "kubernetes aerolclusters, all namespaces"); s.Status != "ok" {
			t.Fatalf("all-namespaces read = %+v", s)
		}
		if strings.Contains(stderr, "no AerolCluster") || strings.Contains(stderr, "no AerolVM pods") {
			t.Fatalf("warned on a full install: %q", stderr)
		}
	})
	t.Run("--namespace aerolvm-system alone still reads the workers", func(t *testing.T) {
		_, files := bundle(t, eks, "--namespace", "aerolvm-system")
		found(t, files)
	})
	t.Run("a login that may not list across namespaces reads the chart's", func(t *testing.T) {
		_, files := bundle(t, without("get aerolclusters.aerolvm.io -A -o json"))
		found(t, files)
		s := supportSourceNamed(t, files, "kubernetes aerolclusters, all namespaces")
		if s.Status != "skipped" || !strings.Contains(s.Note, "(kubectl_failed)") || strings.Contains(s.Note, "KubeErrToken") {
			t.Fatalf("all-namespaces read = %+v", s)
		}
		if s := supportSourceNamed(t, files, "kubernetes aerolclusters aerolvm"); s.Status != "empty" {
			t.Fatalf("aerolvm read = %+v", s)
		}
	})
	t.Run("nothing found is said, not ok", func(t *testing.T) {
		stderr, files := bundle(t, map[string]string{"get aerolclusters.aerolvm.io -A -o json": `{"items":[]}`})
		for _, w := range []string{
			"warning: no AerolCluster in namespace(s) aerolvm, aerolvm-system.",
			"warning: no AerolVM pods in namespace(s) aerolvm, aerolvm-system, aerolvm-workers. Name yours with --namespace and --worker-namespace",
		} {
			if !strings.Contains(stderr, w) {
				t.Errorf("stderr lacks %q:\n%s", w, stderr)
			}
		}
		for _, name := range []string{"kubernetes aerolclusters, all namespaces", "kubernetes pods aerolvm", "kubernetes pods aerolvm-system", "kubernetes pods aerolvm-workers"} {
			if s := supportSourceNamed(t, files, name); s.Status != "empty" || s.Note == "" {
				t.Errorf("%s = %+v, want empty with a note", name, s)
			}
		}
		if string(files["kubernetes/pods.json"]) != "{\n  \"pods\": [],\n  \"sandbox_pods_left_out\": 0\n}\n" {
			t.Errorf("pods.json = %s", files["kubernetes/pods.json"])
		}
		if _, ok := files["kubernetes/events.json"]; ok {
			t.Error("events were read in namespaces with no AerolVM pod")
		}
	})
	t.Run("a named namespace that holds nothing is warned about", func(t *testing.T) {
		stderr, files := bundle(t, eks, "--namespace", "aerolvm-sytem")
		for _, w := range []string{"warning: no AerolCluster in namespace(s) aerolvm-sytem.", "warning: no AerolVM pods in namespace aerolvm-sytem\n"} {
			if !strings.Contains(stderr, w) {
				t.Errorf("stderr lacks %q:\n%s", w, stderr)
			}
		}
		if s := supportSourceNamed(t, files, "kubernetes pods aerolvm-sytem"); s.Status != "empty" {
			t.Errorf("pods read = %+v", s)
		}
		if !strings.Contains(string(files["kubernetes/pods.json"]), "aerolvm-worker-7") {
			t.Error("the workers were not read")
		}
	})
}

// TestSupportBundleSandboxPodsLeftOut: sandbox pods carry the install's
// name label too. A worker namespace that is really the sandboxes' (a
// mistake, or a chart that shares one) must not put a customer's sandbox
// id or image in the bundle: the selector leaves them out, the count says
// how many, and their events are counted with no name.
func TestSupportBundleSandboxPodsLeftOut(t *testing.T) {
	if !strings.Contains(supportPodSelector, "app.kubernetes.io/component!="+supportSandboxComponent) {
		t.Fatalf("the pod selector %q does not leave sandbox pods out", supportPodSelector)
	}
	// A kubectl that ignores the selector still has its sandbox pods
	// dropped.
	var list supportPodList
	if err := json.Unmarshal([]byte(`{"items":[
		{"metadata":{"name":"acme-payroll-agent-sb","labels":{"app.kubernetes.io/component":"sandbox"}},
			"spec":{"containers":[{"name":"sandbox","image":"registry.acme.corp/payroll/agent:q4-merger-rc1"}]}},
		{"metadata":{"name":"aerolvm-worker-0","labels":{"app.kubernetes.io/component":"worker"}}}]}`), &list); err != nil {
		t.Fatal(err)
	}
	g := &supportGather{}
	pods, _, sandboxes := g.kubePods("aerolvm-sandboxes", list)
	if len(pods) != 1 || pods[0]["name"] != "aerolvm-worker-0" || sandboxes != 1 {
		t.Fatalf("pods = %v, sandboxes = %d", pods, sandboxes)
	}
	// Their events: counted by reason, with no object name and no text.
	var el supportEventList
	if err := json.Unmarshal([]byte(`{"items":[{"type":"Normal","reason":"Pulled","count":1,"lastTimestamp":"2026-12-23T10:01:00Z",
		"message":"SandboxEventToken-1212","involvedObject":{"kind":"Pod","name":"acme-payroll-agent-sb"}}]}`), &el); err != nil {
		t.Fatal(err)
	}
	sum := supportEventSummary(g.kubeEvents("aerolvm-sandboxes", el, func(_, _, _ string) bool { return false }))
	b, _ := json.Marshal(sum)
	if strings.Contains(string(b), "acme-payroll-agent-sb") || strings.Contains(string(b), "SandboxEventToken") || sum["other_objects"] != 1 || len(g.text) != 0 {
		t.Fatalf("summary = %s, text = %v", b, g.text)
	}
}

// TestSupportEnvFileLimits: a settings file is read up to 4 MiB. A long
// line (a CA bundle) does not stop the read; a bigger file, or a read
// error, is a failed read with a code, never an "ok" read cut short.
func TestSupportEnvFileLimits(t *testing.T) {
	h := newHarness(t)
	read := func(t *testing.T, content string) (*supportGather, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "sandboxd.env")
		writeTestFile(t, path, content)
		g := &supportGather{a: h.app, o: supportOptions{envFile: path, envFileSet: true}}
		g.readEnvFile()
		return g, path
	}
	g, _ := read(t, "SB_ENABLE_WASM=true\nSB_CLUSTER_CA_BUNDLE="+strings.Repeat("A", 1<<20+10)+"\nSB_ENABLE_CLUSTER=true\n")
	if len(g.sources) != 1 || g.sources[0].Status != "ok" || len(g.files) != 1 ||
		!strings.Contains(string(g.files[0].data), `"SB_ENABLE_CLUSTER": "true"`) {
		t.Fatalf("long line: sources = %+v", g.sources)
	}
	// A file of exactly the cap is read whole.
	g, _ = read(t, "SB_ENABLE_WASM=true\n#"+strings.Repeat("x", supportEnvFileMax-22)+"\n")
	if len(g.sources) != 1 || g.sources[0].Status != "ok" {
		t.Fatalf("a file of the cap: sources = %+v", g.sources)
	}
	for name, content := range map[string]string{
		"a file over the cap": strings.Repeat("SB_ENABLE_WASM=true\n", supportEnvFileMax/20+1),
		"one line over it":    "SB_CLUSTER_CA_BUNDLE=" + strings.Repeat("A", supportEnvFileMax),
	} {
		g, _ = read(t, content)
		if len(g.sources) != 1 || g.sources[0].Status != "failed" || g.sources[0].Code != "too_large" || len(g.files) != 0 {
			t.Fatalf("%s: sources = %+v, files = %d", name, g.sources, len(g.files))
		}
	}
	// A path that opens but cannot be read (a folder).
	g = &supportGather{a: h.app, o: supportOptions{envFile: t.TempDir(), envFileSet: true}}
	g.readEnvFile()
	if len(g.sources) != 1 || g.sources[0].Code != "read_failed" || len(g.files) != 0 {
		t.Fatalf("folder: sources = %+v", g.sources)
	}
	if !strings.Contains(h.stderr.String(), "could not read env file (read_failed)") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
}

// TestSupportBundleJSONIncludeTextWarns: with --json, stdout is JSON for
// a program, so the free-text warning goes to stderr for the person.
func TestSupportBundleJSONIncludeTextWarns(t *testing.T) {
	f := newSupportFake(t)
	h, env := supportSetup(t, f)
	out := filepath.Join(t.TempDir(), "b.tar.gz")
	if code := h.run("support", "bundle", "--json", "--include-text", "--yes", "-o", out, "--env-file", env, "--kube-context", "prod-eks"); code != exitOK {
		t.Fatalf("bundle = %d\n%s", code, h.transcript(code))
	}
	if !strings.Contains(h.stderr.String(), "warning: free text is IN this bundle") {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
	var preview map[string]any
	h.jsonOut(&preview)
	// Without --include-text there is no warning.
	h2, env2 := supportSetup(t, newSupportFake(t))
	if code := h2.run("support", "bundle", "--json", "--yes", "-o", filepath.Join(t.TempDir(), "c.tar.gz"), "--env-file", env2); code != exitOK || strings.Contains(h2.stderr.String(), "free text is IN") {
		t.Fatalf("no --include-text = %d %q", code, h2.stderr.String())
	}
}

// TestSupportBundleOutputSafety: -o never follows a link, never writes
// into a folder, and the file is for its owner only.
func TestSupportBundleOutputSafety(t *testing.T) {
	f := newSupportFake(t)
	h, env := supportSetup(t, f)
	dir := t.TempDir()
	target := filepath.Join(dir, "target-not-created")
	link := filepath.Join(dir, "link.tar.gz")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if code := h.run("support", "bundle", "--yes", "-o", link, "--env-file", env); code != exitUsage {
		t.Errorf("a dangling link at -o = %d, want a usage error", code)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the link's target was made: %v", err)
	}
	if code := h.run("support", "bundle", "--yes", "-o", dir, "--env-file", env); code != exitUsage {
		t.Errorf("a folder at -o = %d, want a usage error", code)
	}
	out := filepath.Join(dir, "b.tar.gz")
	if code := h.run("support", "bundle", "--yes", "-o", out, "--env-file", env); code != exitOK {
		t.Fatalf("bundle = %d %s", code, h.stderr.String())
	}
	if st, err := os.Stat(out); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("mode = %v, %v; want 0600", st, err)
	}
}

// TestSupportBundleOneInstall: a kube cluster can hold more than one
// AerolVM install (a second cell, another team's, one per customer). A
// bundle is for one ticket, so with no --namespace and AerolClusters in two
// namespaces it reads nothing of either, names the namespaces on screen
// only, and writes nothing. --namespace picks one; --all-installs reads all.
func TestSupportBundleOneInstall(t *testing.T) {
	cluster := func(name, ns string) string {
		return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":%q,"generation":1},"spec":{"version":"v0.7.13"},"status":{"phase":"Ready"}}`, name, ns)
	}
	pods := func(ns string) string { return "get pods -n " + ns + " -l " + supportPodSelector + " -o json" }
	two := map[string]string{
		// Two AerolClusters in one namespace are one install.
		"get aerolclusters.aerolvm.io -A -o json": `{"items":[` + cluster("prod", "aerolvm-system") + `,` + cluster("prod-b", "aerolvm-system") + `,` +
			cluster("acme-payroll", "tenant-acme-payroll") + `]}`,
		"get aerolclusters.aerolvm.io -n aerolvm-system -o json":      `{"items":[` + cluster("prod", "aerolvm-system") + `]}`,
		"get aerolclusters.aerolvm.io -n tenant-acme-payroll -o json": `{"items":[` + cluster("acme-payroll", "tenant-acme-payroll") + `]}`,
		pods("aerolvm-system"):      `{"items":[{"metadata":{"name":"aerolvm-server-0","labels":{"app.kubernetes.io/component":"server"}},"status":{"phase":"Running"}}]}`,
		pods("tenant-acme-payroll"): `{"items":[{"metadata":{"name":"acme-payroll-server-0","labels":{"app.kubernetes.io/component":"server"}},"status":{"phase":"Running"}}]}`,
	}
	run := func(t *testing.T, args ...string) (h *harness, code int, out string, calls []string) {
		t.Helper()
		h, env := supportSetup(t, newSupportFake(t))
		var contexts []string
		inner := fakeSupportKubectl(t, two, &contexts)
		supportKubectl = func(kubeContext string) func(context.Context, ...string) ([]byte, error) {
			run := inner(kubeContext)
			return func(ctx context.Context, args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(args, " "))
				return run(ctx, args...)
			}
		}
		out = filepath.Join(t.TempDir(), "b.tar.gz")
		code = h.run(append([]string{"support", "bundle", "--yes", "-o", out, "--env-file", env, "--kube-context", "shared"}, args...)...)
		return h, code, out, calls
	}

	t.Run("two installs and no --namespace: nothing read, nothing written", func(t *testing.T) {
		h, code, out, calls := run(t)
		if code != exitUsage {
			t.Fatalf("code = %d\n%s", code, h.transcript(code))
		}
		want := "found 2 AerolVM installs, in namespaces aerolvm-system, tenant-acme-payroll. A bundle reads one: name yours with --namespace, or read them all with --all-installs. Nothing was written"
		if !strings.Contains(h.stderr.String(), want) {
			t.Fatalf("stderr = %q", h.stderr.String())
		}
		if len(calls) != 1 || calls[0] != "get aerolclusters.aerolvm.io -A -o json" {
			t.Fatalf("kubectl ran %v; want only the list of AerolClusters", calls)
		}
		if h.stdout.String() != "" || strings.Contains(h.stderr.String(), "acme-payroll-server") {
			t.Fatalf("an install's contents were shown:\n%s", h.transcript(code))
		}
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a bundle was written")
		}
		// A script that worked before now stops here, so the help and the
		// page both say so (review round 3).
		page, err := os.ReadFile(filepath.Join(repoRoot, "docs/src/content/docs/support-bundle.mdx"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(supportHelp, "writes nothing, and exits 2") || !bytes.Contains(page, []byte("writes nothing, and exits with code 2")) {
			t.Error("the help or the support bundle page does not say a second install exits 2")
		}
	})
	t.Run("--namespace reads that install only", func(t *testing.T) {
		h, code, out, _ := run(t, "--namespace", "aerolvm-system")
		if code != exitOK {
			t.Fatalf("code = %d\n%s", code, h.transcript(code))
		}
		_, stream, files := readSupportBundle(t, out)
		if !strings.Contains(string(files["kubernetes/pods.json"]), "aerolvm-server-0") || bytes.Contains(stream, []byte("acme-payroll")) {
			t.Fatalf("pods = %s", files["kubernetes/pods.json"])
		}
	})
	t.Run("--all-installs reads every one", func(t *testing.T) {
		h, code, out, _ := run(t, "--all-installs")
		if code != exitOK {
			t.Fatalf("code = %d\n%s", code, h.transcript(code))
		}
		_, _, files := readSupportBundle(t, out)
		for _, w := range []string{"aerolvm-server-0", "acme-payroll-server-0"} {
			if !strings.Contains(string(files["kubernetes/pods.json"]), w) {
				t.Errorf("pods lack %s:\n%s", w, files["kubernetes/pods.json"])
			}
		}
	})
}

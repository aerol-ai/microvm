package safety

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Managed mode's install (plans/managed-sandbox-plane.md Phase 6 item 1):
// the installer run for real against the stub tools of
// eks_stack_render_test.go, with the Install properties of a managed stack.
// The cell's CAs, the enrollment token, the data ring and the enrollment
// wait, offline.

// testEnrollmentToken is what the stub Secrets Manager holds. It has the
// characters a token may have and a shell or YAML might trip on.
const testEnrollmentToken = `aet_Stub-token.only!for~tests=$x'"#`

// tokenFingerprint is EnrollmentTokenFingerprintFunction's answer: the
// first 16 hex digits of the token's SHA-256.
func tokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:16]
}

// eksManagedInstallerEnv is eksInstallerEnv with a managed stack's Install
// properties (Install's !If [Managed, ...] ones). The ARNs only need to
// look like ARNs here.
func eksManagedInstallerEnv() map[string]string {
	env := eksInstallerEnv()
	for k, v := range map[string]string{
		"API_URL":                      "https://api.cell-1.example",
		"JOIN_URL":                     "https://join.cell-1.example:443",
		"LINK_ENDPOINTS":               "link-a.cell-1.example:443,link-b.cell-1.example:7443",
		"ENROLL_URL":                   "https://enroll.link.example",
		"ENROLLMENT_TOKEN_SECRET_ARN":  "arn:aws:secretsmanager:us-east-1:ACCOUNT:secret:EnrollmentTokenSecret-AbCdEf",
		"DATA_RING_KEY_ARN":            "arn:aws:kms:us-east-1:ACCOUNT:key/data-ring",
		"DATA_RING_ROLE_ARN":           "arn:aws:iam::ACCOUNT:role/aerolvm-DataRingRole",
		"ENROLLMENT_TOKEN_FINGERPRINT": tokenFingerprint(testEnrollmentToken),
		// A managed cell needs a release whose CLI has k8s install --managed.
		"AEROLVM_VERSION": "0.8.2",
	} {
		env[k] = v
	}
	return env
}

// managedRun runs the installer as a managed stack with the stub token, new
// stub CAs, the stub ring pod's wrapped file and a CLI with verify
// --no-probes, plus extra. pin is the stub data-plane CA's.
func managedRun(t *testing.T, env map[string]string, extra map[string]string) (eksInstallerRun, string) {
	t.Helper()
	root, dataPlane, pin := stubCAs(t)
	all := map[string]string{"STUB_TOKEN": testEnrollmentToken, "STUB_RING_MESSAGE": `{"stub":"wrapped ring"}`, "STUB_NO_PROBES": "1",
		"STUB_ROOT_CA": root, "STUB_DATA_PLANE_CA": dataPlane}
	for k, v := range extra {
		all[k] = v
	}
	return runEKSInstaller(t, eksInstallerScript(t, eksStack(t)), env, eksChartValues(t), all), pin
}

// TestEKSStackManagedInstallIsPinned pins what a managed stack does in its
// cluster, byte for byte, as TestEKSStackDefaultInstallIsPinned does for a
// default one (testdata/eks_stack/managed_install.golden). A change meant
// shows up here first: check it, then run with AEROLVM_UPDATE_GOLDEN=1.
func TestEKSStackManagedInstallIsPinned(t *testing.T) {
	pinManagedInstall(t, eksManagedInstallerEnv(), nil, "managed_install.golden")
}

// pinManagedInstall runs the installer as a managed stack with env and
// extra, and compares what it does in its cluster with the golden file
// testdata/eks_stack/<golden>.
func pinManagedInstall(t *testing.T, env, extra map[string]string, goldenName string) {
	t.Helper()
	run, pin := managedRun(t, env, extra)
	if run.err != nil {
		t.Fatalf("the installer failed: %v\n%s", run.err, run.output)
	}
	status, reason, verify := eksRunAnswer(run)
	if status != "SUCCESS" {
		t.Fatalf("the installer answered %s: %s\n%s", status, reason, run.output)
	}
	if !strings.Contains(reason, "linked to Aerol") || !strings.HasPrefix(verify, "passed, without probe sandboxes") {
		t.Errorf("the answer says %q, InstallCheck %q; they must say the cell is linked, and that verify ran without its probes", reason, verify)
	}
	// The CAs are new each run, so their pin is named, not pinned
	// (TestEKSStackManagedInstallKeepsTheTokenOut checks its value).
	got := eksInstallerRender(t, run)
	if !strings.Contains(got, pin) {
		t.Fatal("the install has no rolePins.dataPlane of the stub data-plane CA")
	}
	got = strings.ReplaceAll(got, pin, "sha256:<the data-plane CA's pin>")
	// aerolvm k8s install stamps its one approval of each trial CA with the
	// time it ran.
	got = regexp.MustCompile(`"lastTransitionTime":"[0-9TZ:-]+"`).ReplaceAllString(got, `"lastTransitionTime":"<when it ran>"`)
	got = regexp.MustCompile(`cas-approved: "[0-9TZ:-]+"`).ReplaceAllString(got, `cas-approved: "<when it ran>"`)
	golden := filepath.Join(repoRoot(t), "integration-tests", "safety", "testdata", "eks_stack", goldenName)
	if os.Getenv("AEROLVM_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with AEROLVM_UPDATE_GOLDEN=1 to write it)", err)
	}
	if got != string(want) {
		t.Fatalf("a managed stack now installs differently from %s:\n%s", golden, lineDiff(string(want), got))
	}
}

// The enrollment token goes from Secrets Manager into the Secret the
// operator trades through pipes only: it is in no command line, no log
// line, no file the installer writes and no answer to CloudFormation, and
// the Secret holds exactly it. Once the cell links, its Kubernetes copy
// goes. The values give the chart a remote cell: the addresses quoted, the
// data-plane CA's pin the hash of its key, the IRSA role on the accounts.
func TestEKSStackManagedInstallKeepsTheTokenOut(t *testing.T) {
	run, pin := managedRun(t, eksManagedInstallerEnv(), nil)
	if run.err != nil {
		t.Fatalf("the installer failed: %v\n%s", run.err, run.output)
	}
	if got := run.secrets["aerolvm-enrollment-token"]; got != testEnrollmentToken {
		t.Errorf("the Secret aerolvm-enrollment-token holds %q, want the token from Secrets Manager", got)
	}
	for where, text := range map[string]string{"the stub log": run.log, "the installer's output": run.output, "the answer": eksInstallerRender(t, run)} {
		if strings.Contains(text, testEnrollmentToken) || strings.Contains(text, "aet_Stub") {
			t.Errorf("the token is in %s", where)
		}
	}
	err := filepath.WalkDir(run.work, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if raw, rerr := os.ReadFile(path); rerr == nil && strings.Contains(string(raw), "aet_Stub") {
			t.Errorf("the installer wrote the token to %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(run.log, " -n aerolvm-system create secret generic aerolvm-enrollment-token --from-file=token=/dev/stdin --dry-run=client -o yaml\n") {
		t.Error("the token Secret is not made from stdin")
	}
	// A client-side apply keeps a copy of a Secret's data in an annotation.
	// The stub logs a Secret's document up to its data (#2807).
	if !strings.Contains(run.log, " apply --server-side --field-manager=aerolvm-stack -f -\n<a Secret; its data not shown>\napiVersion: v1\nkind: Secret\nmetadata:\n  name: aerolvm-enrollment-token\n") {
		t.Error("the token Secret is not applied server-side")
	}
	if strings.Contains(run.log, " apply -f -\n<a Secret; its data not shown>\n") {
		t.Error("a Secret is applied client-side")
	}
	enrolled := strings.Index(run.log, " -n aerolvm-system wait aerolcluster/aerolvm --for=condition=Enrolled --timeout=1800s")
	gone := strings.Index(run.log, " -n aerolvm-system delete secret aerolvm-enrollment-token --ignore-not-found")
	if enrolled < 0 || gone < enrolled {
		t.Error("the token's Kubernetes copy must go once the cell is Enrolled, and only then")
	}
	if got := run.secrets["aerolvm-data-ring-wrapped"]; got != `{"stub":"wrapped ring"}` {
		t.Errorf("the Secret aerolvm-data-ring-wrapped holds %q, want the ring pod's termination message", got)
	}

	values := managedValuesFile(t, run.log)
	for _, want := range []string{
		`apiURL: "https://api.cell-1.example"`,
		`joinURL: "https://join.cell-1.example:443"`,
		`endpoints: ["link-a.cell-1.example:443", "link-b.cell-1.example:7443"]`,
		`enrollURL: "https://enroll.link.example"`,
		`enrollmentTokenSecret: aerolvm-enrollment-token`,
		`annotations: { eks.amazonaws.com/role-arn: "arn:aws:iam::ACCOUNT:role/aerolvm-DataRingRole" }`,
		`dataPlane: ["` + pin + `"]`,
		`subCAIssuerRef: { kind: ClusterIssuer, name: aerolvm-root }`,
	} {
		if !strings.Contains(values, want) {
			t.Errorf("the install's values have no %s:\n%s", want, values)
		}
	}
}

// managedValuesFile is the values aerolvm k8s install wrote for the
// remote cell, as helm got them.
func managedValuesFile(t *testing.T, log string) string {
	t.Helper()
	const start = "---- values /tmp/aerolvm-install/values-managed.yaml\n"
	i := strings.Index(log, start)
	if i < 0 {
		t.Fatal("helm got no /tmp/aerolvm-install/values-managed.yaml")
	}
	body := log[i+len(start):]
	return body[:strings.Index(body, "---- end\n")]
}

// stubCAs makes the cell's two CAs as cert-manager would hold them: a
// self-signed root, and a data-plane CA it signs, whose tls.crt is that CA
// then the root. Made at run time, so no certificate file sits in the
// repository. pin is rolePins.dataPlane for it, worked out here from its
// key rather than with openssl as the installer does.
func stubCAs(t *testing.T) (root, dataPlane, pin string) {
	t.Helper()
	dir := t.TempDir()
	newCA := func(cn string, curve elliptic.Curve, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	rootCert, rootKey, rootPEM := newCA("AerolVM test root", elliptic.P384(), nil, nil)
	dpCert, _, dpPEM := newCA("AerolVM test data plane", elliptic.P256(), rootCert, rootKey)
	root, dataPlane = filepath.Join(dir, "root.crt"), filepath.Join(dir, "data-plane.crt")
	if err := os.WriteFile(root, rootPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataPlane, append(dpPEM, rootPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(dpCert.RawSubjectPublicKeyInfo)
	return root, dataPlane, "sha256:" + hex.EncodeToString(sum[:])
}

// What a managed install does when the token, the ring or the enrollment
// is not as it should be, and on a stack update after the cell has linked.
func TestEKSStackManagedInstallCases(t *testing.T) {
	for _, tc := range []struct {
		name  string
		env   map[string]string
		extra map[string]string
		// status is the answer, and reason is in its reason; verify starts
		// its InstallCheck, when given.
		status, reason, verify string
		// has and lacks are in, or not in, the stub log.
		has, lacks []string
		// secrets are the Secrets made from stdin, sorted.
		secrets []string
	}{
		{
			name: "Secrets Manager holds another token", env: map[string]string{"ENROLLMENT_TOKEN_FINGERPRINT": tokenFingerprint("an older token")},
			status: "FAILED", reason: "Secrets Manager does not hold the token this stack operation stored",
			lacks: []string{"helm upgrade --install aerolvm"}, secrets: []string{},
		},
		{
			// The cell keeps its root: an update makes no new one (#2799).
			name: "an update after the cell linked", extra: map[string]string{"STUB_ENROLLED": "True", "STUB_RING_EXISTS": "1", "STUB_ROOT_EXISTS": "1"},
			status: "SUCCESS", has: []string{"helm upgrade --install aerolvm", "delete secret aerolvm-enrollment-token"},
			lacks: []string{"secretsmanager", "aerolvm-ring-wrap", `"name":"aerolvm-root-ca"`}, secrets: []string{"aerolvm-data-plane-ca-chain"},
		},
		{
			name: "a cell that has its ring", extra: map[string]string{"STUB_RING_EXISTS": "1"},
			status: "SUCCESS", lacks: []string{"aerolvm-ring-wrap"}, secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-enrollment-token"},
		},
		{
			name: "the ring pod fails", extra: map[string]string{"STUB_RING_PHASE": "Failed", "STUB_RING_MESSAGE": "kms: AccessDeniedException"},
			status: "FAILED", reason: "the data ring pod aerolvm-workers/aerolvm-ring-wrap is Failed: kms: AccessDeniedException", lacks: []string{"create secret generic aerolvm-data-ring-wrapped", "condition=Enrolled"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-enrollment-token"},
		},
		{
			name: "the ring pod hands back nothing", extra: map[string]string{"STUB_RING_MESSAGE": ""},
			status: "FAILED", reason: "handed back nothing", lacks: []string{"create secret generic aerolvm-data-ring-wrapped"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-enrollment-token"},
		},
		{
			name:   "the enrollment does not finish",
			extra:  map[string]string{"STUB_ENROLL_TIMEOUT": "1", "STUB_ENROLLED_AT": "CSRHandedOut: sign the CSR in Secret aerolvm-sub-ca-enrollment"},
			status: "FAILED", reason: "waiting for the managed cell: the cell has not linked to Aerol (after 1800s): its enrollment is at CSRHandedOut: sign the CSR in Secret aerolvm-sub-ca-enrollment",
			lacks:   []string{"delete secret aerolvm-enrollment-token"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
		// Install runs again on every update. A read that fails must stop
		// the run, never pass for "not there": a second ring over the
		// cell's own, or the spent token back in the cluster.
		{
			name: "the ring check fails", extra: map[string]string{"STUB_RING_GET_FAIL": "1"},
			status: "FAILED", reason: "checking for the cell's data ring",
			lacks:   []string{"aerolvm-ring-wrap", "create secret generic aerolvm-data-ring-wrapped", "condition=Enrolled"},
			secrets: []string{},
		},
		{
			name: "the linked check fails", extra: map[string]string{"STUB_ENROLL_GET_FAIL": "1"},
			status: "FAILED", reason: "checking whether the cell has linked to Aerol",
			lacks: []string{"secretsmanager", "aerolvm-enrollment-token", "helm upgrade --install aerolvm"}, secrets: []string{},
		},
		{
			name: "the CRD check fails", extra: map[string]string{"STUB_CRD_GET_FAIL": "1"},
			status: "FAILED", reason: "checking whether the cell has linked to Aerol",
			lacks: []string{"secretsmanager", "get aerolcluster aerolvm", "helm upgrade --install aerolvm"}, secrets: []string{},
		},
		{
			name: "a first install, before the CRD", extra: map[string]string{"STUB_NO_CRD": "1"},
			status: "SUCCESS", has: []string{"kubectl get crd aerolclusters.aerolvm.io --ignore-not-found -o name", "secretsmanager get-secret-value"},
			lacks:   []string{" -n aerolvm-system get aerolcluster aerolvm --ignore-not-found"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
		// The wait ends 50 minutes into the build, before CodeBuild's 55,
		// so the answer still says where the enrollment got to.
		{
			// The steps before used up the build: one look and no wait, so
			// the answer still beats CodeBuild's limit.
			name: "the build is near its end",
			env:  map[string]string{"CODEBUILD_START_TIME": strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)},
			extra: map[string]string{"STUB_ENROLL_TIMEOUT": "1",
				"STUB_ENROLLED_AT": "SignedSubCABack: waiting for the cell's first gateway"},
			status: "FAILED", reason: "no time was left to wait, so it looked once): its enrollment is at SignedSubCABack: waiting for the cell's first gateway",
			has:     []string{"--for=condition=Enrolled --timeout=0s --request-timeout=20s"},
			lacks:   []string{"--timeout=1800s", "delete secret aerolvm-enrollment-token"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
		{
			// A slow update of a cell that has already linked: the one look
			// finds it linked, so the stack stays as it is.
			name:   "linked, the build is near its end",
			env:    map[string]string{"CODEBUILD_START_TIME": strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)},
			status: "SUCCESS", has: []string{"--for=condition=Enrolled --timeout=0s --request-timeout=20s", "delete secret aerolvm-enrollment-token"},
			lacks:   []string{"--timeout=1800s"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
		// A ring that appeared between the check and the write: the create
		// fails, the run stops, and the cell keeps that ring. Never applied
		// over it.
		{
			name: "the ring appears before it is written", extra: map[string]string{"STUB_RING_CREATE_FAIL": "1"},
			status: "FAILED", reason: "AlreadyExists",
			has:     []string{" create -f -\n<a Secret; its data not shown>\napiVersion: v1\nkind: Secret\nmetadata:\n  name: aerolvm-data-ring-wrapped\n"},
			lacks:   []string{"--field-manager=aerolvm-stack -f -\n<a Secret; its data not shown>\napiVersion: v1\nkind: Secret\nmetadata:\n  name: aerolvm-data-ring-wrapped\n", "condition=Enrolled"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
		{
			name:   "a build that just started",
			env:    map[string]string{"CODEBUILD_START_TIME": strconv.FormatInt(time.Now().UnixMilli(), 10)},
			status: "SUCCESS", has: []string{"--for=condition=Enrolled --timeout=1800s"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
		{
			name: "verify finds a problem", extra: map[string]string{"STUB_VERIFY_FAIL": "1"},
			status: "SUCCESS", verify: "failed: read the installer log",
			has:     []string{"aerolvm k8s verify --namespace aerolvm-system --worker-namespace aerolvm-workers --no-probes\n"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
		// A release's CLI from before --no-probes would fail every probe
		// row for want of an API token, so verify is not run.
		{
			name: "a CLI without verify --no-probes", extra: map[string]string{"STUB_NO_PROBES": ""},
			status: "SUCCESS", verify: "not run: the aerolvm CLI",
			has:     []string{"aerolvm k8s verify --help\n"},
			lacks:   []string{"aerolvm k8s verify --namespace", "--probe-runtimes", "cosign"},
			secrets: []string{"aerolvm-data-plane-ca-chain", "aerolvm-data-ring-wrapped", "aerolvm-enrollment-token"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := eksManagedInstallerEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			run, _ := managedRun(t, env, tc.extra)
			status, reason, verify := eksRunAnswer(run)
			if status != tc.status || !strings.Contains(reason, tc.reason) {
				t.Fatalf("the installer answered %s %q, want %s with %q\n%s", status, reason, tc.status, tc.reason, run.output)
			}
			if !strings.HasPrefix(verify, tc.verify) {
				t.Errorf("InstallCheck says %q, want it to start %q", verify, tc.verify)
			}
			for _, s := range tc.has {
				if !strings.Contains(run.log, s) {
					t.Errorf("the installer did not run %q", s)
				}
			}
			for _, s := range tc.lacks {
				if strings.Contains(run.log, s) {
					t.Errorf("the installer ran %q", s)
				}
			}
			made := slices.Sorted(maps.Keys(run.secrets))
			if !slices.Equal(made, tc.secrets) {
				t.Errorf("the installer made the Secrets %v from stdin, want %v", made, tc.secrets)
			}
			if strings.Contains(run.output, "aet_Stub") || strings.Contains(reason, "aet_Stub") {
				t.Error("the token is in the installer's output or its answer")
			}
		})
	}
}

// The wait for Enrolled must end while the build still runs: CodeBuild
// stops a build at TimeoutInMinutes with no answer of the installer's, so
// the Enrolled condition's reason would be lost. Five minutes are left for
// the reason to reach CloudFormation. With a Domain or the sandboxes'
// issuer it ends 10 minutes before the waits after it end, so a cell
// that links late still leaves the certificate, and then the issuer,
// their time.
func TestEKSStackEnrolledWaitEndsBeforeTheBuild(t *testing.T) {
	stack := eksStack(t)
	build, err := strconv.Atoi(node(stack, "Resources", "Installer", "Properties", "TimeoutInMinutes").Value)
	if err != nil {
		t.Fatal(err)
	}
	script := eksInstallerScript(t, stack)
	minute := func(re string) int {
		t.Helper()
		m := regexp.MustCompile(re).FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("the installer has no %s", re)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	// aerolvm k8s install waits for Enrolled until --enroll-by, and for
	// the edge's certificate until --finish-by.
	if !strings.Contains(script, `--enroll-by "$((CODEBUILD_START_TIME / 1000 + end_min * 60))"`) {
		t.Fatal("the installer does not bound the Enrolled wait by the build's start (CODEBUILD_START_TIME)")
	}
	end := minute(`local end_min=(\d+)\n`)
	withDomain := minute(`\[ -z "\$\{DOMAIN:-\}\$\{ISSUER_URL:-\}" \] \|\| end_min=(\d+)\n`)
	edge := minute(`--finish-by "\$\(\(CODEBUILD_START_TIME / 1000 \+ (\d+) \* 60\)\)"`)
	issuer := minute(`issuer_s=\$\(\(CODEBUILD_START_TIME / 1000 \+ (\d+) \* 60 - now\)\)`)
	if end > build-5 || edge > build-5 || issuer > build-5 {
		t.Errorf("the Enrolled wait may run to %d minutes into the build, the certificate's to %d and the issuer's to %d; CodeBuild stops it at %d, so end them by %d", end, edge, issuer, build, build-5)
	}
	if withDomain > edge-10 || withDomain > issuer-10 {
		t.Errorf("with a Domain or the issuer the Enrolled wait ends at minute %d, the certificate's at %d and the issuer's at %d: a late link leaves them under 10 minutes", withDomain, edge, issuer)
	}
	// The certificate's wait comes first, in the install: the gateways write
	// the issuer within a pass of linking, so it is ready by then, and the
	// certificate needs its whole 10 minutes.
	if !regexp.MustCompile(`managed_install -f [^\n]*\n\s*managed_finish\n`).MatchString(script) {
		t.Error("the installer does not wait for the issuer (managed_finish) after the install, which waits for the edge's certificate")
	}
	src := readRepoFile(t, "cmd", "aerolvm", "k8s_install_cmd.go")
	if !strings.Contains(src, `fs.DurationVar(&o.edgeTimeout, "edge-timeout", 10*time.Minute, "")`) {
		t.Error("aerolvm k8s install no longer waits 10 minutes for the edge's certificate by default")
	}
}

package safety

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// The M2-on-EKS kit's local preflight (m2-eks.sh local_preflight): every
// local tool the planned steps use, built and tried before anything is paid
// for, in a dry run too. Runs m2e-1207b (a python with no boto3) and
// m2e-1208a (an envbox-seal build that could never work) each died hours in
// on a local tool.

// m2ePrebuiltOnce holds the tools the kit's tests hand the preflight
// (M2E_PREBUILT): the real envbox-seal, built once for the whole package,
// and an aerolvm stand-in that only answers version (a build of the CLI in
// each test would cost minutes). TestMain removes the folder.
var m2ePrebuiltOnce struct {
	sync.Once
	dir string
	err error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if d := m2ePrebuiltOnce.dir; d != "" {
		_ = os.RemoveAll(d)
	}
	os.Exit(code)
}

func m2ePrebuilt(t *testing.T) string {
	t.Helper()
	needTools(t, "go")
	src, root := k8sFile(t, "m2", "envbox-seal.go"), repoRoot(t)
	m2ePrebuiltOnce.Do(func() {
		dir, err := os.MkdirTemp("", "m2e-prebuilt-")
		if err != nil {
			m2ePrebuiltOnce.err = err
			return
		}
		m2ePrebuiltOnce.dir = dir
		cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "envbox-seal"), src)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			m2ePrebuiltOnce.err = fmt.Errorf("go build envbox-seal.go: %v\n%s", err, out)
			return
		}
		m2ePrebuiltOnce.err = os.WriteFile(filepath.Join(dir, "aerolvm"),
			[]byte("#!/bin/sh\n[ \"$1\" = version ] && { echo dev; exit 0; }\necho \"aerolvm stand-in: $*\" >&2\nexit 99\n"), 0o755)
	})
	if m2ePrebuiltOnce.err != nil {
		t.Fatal(m2ePrebuiltOnce.err)
	}
	return m2ePrebuiltOnce.dir
}

// m2eStubPython is a python with boto3 as the kit asks it: boto3_check's
// import, and presign_link's link (made up, SigV4 in shape: the real one
// is TestM2EKSPresignIsSigV4's); anything else runs python3.
func m2eStubPython(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "python-with-boto3")
	mustWrite(t, p, `#!/bin/sh
case "$*" in
  "-I -c import boto3") exit 0 ;;
  *generate_presigned_url*) shift 3
    printf 'https://%s.s3.%s.amazonaws.com/%s?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=stub&X-Amz-Signature=stub\n' "$1" "$3" "$2"; exit 0 ;;
esac
exec python3 "$@"
`)
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// m2ePreflightEnv is the seam m2eRun gives every dry run: the prebuilt
// tools and the python above.
func m2ePreflightEnv(t *testing.T) []string {
	t.Helper()
	return []string{"M2E_PREBUILT=" + m2ePrebuilt(t), "AEROL_PYTHON=" + m2eStubPython(t)}
}

// m2ePreflightFns are local_preflight and its checks, from m2-eks.sh.
var m2ePreflightFns = []string{"local_preflight", "pf_planned", "pf_try", "pf_commands", "pf_cost", "pf_n1_stats", "pf_get",
	"pf_aerolvm", "pf_envbox_seal", "pf_presign", "pf_credentials"}

// m2ePreflightPre is the world local_preflight runs in: the run's settings,
// the planned steps and phases, cost.py as m2-eks.sh runs it, the real
// mask, and proof.sh's build, seal and presign helpers.
func m2ePreflightPre(t *testing.T, sd, dry, steps, phases string) string {
	t.Helper()
	pre := "sd=" + shellQuote(sd) + "\ndry=" + dry + "\nsteps=(" + steps + ")\nphases=" + phases + "\nREGION=us-east-1\n" +
		"K8S=" + shellQuote(k8sFile(t)) + "\nCOST=(python3 -I " + shellQuote(k8sFile(t, "m2-eks", "cost.py")) +
		" --scope all --workers 3 --system 2 --system-type m7i.xlarge --kvm-type m8i.xlarge --nitro-type m7i.xlarge)\n" +
		shellFunc(t, "m1/m1-lib.sh", "masked") + `say() { echo "SAY $*"; }
bad() { echo "BAD $*"; exit 2; }
`
	for _, fn := range []string{"seal_with", "envbox_seal_build", "aerolvm_build", "presign_link"} {
		pre += shellFunc(t, "m2-eks/proof.sh", fn)
	}
	return pre
}

// m2eBoto3Python is a python3 with boto3 if this machine has one (for a
// real offline presign), or the stand-in; real says which.
func m2eBoto3Python(t *testing.T) (py string, real bool) {
	t.Helper()
	for _, p := range []string{os.Getenv("AEROL_PYTHON"), "python3"} {
		if p == "" {
			continue
		}
		if exec.Command(p, "-I", "-c", "import boto3, botocore.config").Run() == nil {
			return p, true
		}
	}
	return m2eStubPython(t), false
}

// The one run of the real preflight: envbox-seal and the aerolvm CLI built
// with the kit's own build commands against this source tree (no build tag:
// run m2e-1208a's -tags ignore turned on the standard library's ignored
// generators, and the build failed), each tried, with n1-stats.py, cost.py
// and the presign (boto3's own, offline, when this machine has boto3).
func TestM2EKSPreflightBuildsTheRealTools(t *testing.T) {
	needTools(t, "go", "python3", "jq", "perl")
	sd := t.TempDir()
	py, real := m2eBoto3Python(t)
	if !real {
		t.Log("no python with boto3 here: the presign check runs on the stand-in (TestM2EKSPresignIsSigV4 has the real one where boto3 is)")
	}
	pre := m2ePreflightPre(t, sd, "1", "kvm-n1 conf-verify conf-proof", "kvm,confidential") +
		"src_tree() { echo " + shellQuote(repoRoot(t)) + "; }\nKIT_PY=" + shellQuote(py) + "\n"
	out, code := m2eFuncs(t, pre, m2ePreflightFns, `local_preflight
echo "AEROLVM $("$sd/aerolvm" version)"`)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, w := range []string{"SAY preflight: local commands: ok", "SAY preflight: cost.py, as the cost check after each step runs it: ok",
		"SAY preflight: n1-stats.py: ok (read three creates: p50 1250 ms)", "SAY preflight: the aerolvm CLI (verify, conf-proof): ok",
		"SAY preflight: envbox-seal (conf-proof's sealed env): ok (sealed a test env to a throwaway P-256 key and opened it again)",
		"SAY preflight: a SigV4 PUT link (conf-proof's presign): ok", "SAY preflight: AWS credentials that outlast the run: ok (dry-run:"} {
		if !strings.Contains(out, w) {
			t.Errorf("the preflight lacks %q:\n%s", w, out)
		}
	}
	for _, f := range []string{"envbox-seal", "aerolvm"} {
		st, err := os.Stat(filepath.Join(sd, f))
		if err != nil || st.Mode()&0o111 == 0 || st.Size() < 1<<20 {
			t.Errorf("%s was not built into the run's folder: %v", f, err)
		}
	}
	if strings.Contains(out, "BAD") || !strings.Contains(out, "AEROLVM ") {
		t.Errorf("the built aerolvm did not run:\n%s", out)
	}
}

// A tool that fails refuses the run before anything starts, saying which
// and why; each is tried only for the steps that use it; down, teardown,
// the estimate and final alone try nothing (cleanup must always run); and
// an older invocation's binary is never used.
func TestM2EKSPreflightRefuses(t *testing.T) {
	needTools(t, "python3", "jq", "perl")
	good := m2ePrebuilt(t)
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(good, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	expiry := func(d time.Duration) string {
		return `{"Version": 1, "AccessKeyId": "AKIAEXAMPLEKEYID0000", "SecretAccessKey": "SECRET-NEVER-PRINTED", "SessionToken": "TOKEN-NEVER-PRINTED", "Expiration": "` +
			time.Now().UTC().Add(d).Format(time.RFC3339) + `"}`
	}
	const (
		seal  = "SAY preflight: envbox-seal (conf-proof's sealed env): "
		cli   = "SAY preflight: the aerolvm CLI (verify, conf-proof): "
		link  = "SAY preflight: a SigV4 PUT link (conf-proof's presign): "
		n1    = "SAY preflight: n1-stats.py: "
		cost  = "SAY preflight: cost.py, as the cost check after each step runs it: "
		creds = "SAY preflight: AWS credentials that outlast the run: "
		cmds  = "SAY preflight: local commands: "
		bad   = "BAD the local preflight failed (above)"
	)
	for _, tc := range []struct {
		name, steps, dry, extra string
		tools                   map[string]string // M2E_PREBUILT's files; nil is the good ones
		code                    int
		want, not               []string
	}{
		{name: "every tool works", steps: "kvm-n1 conf-verify conf-proof", dry: "1", code: 0,
			want: []string{cmds + "ok", cost + "ok", n1 + "ok", cli + "ok", seal + "ok", link + "ok", creds + "ok"}},
		{name: "a box that does not open", steps: "conf-proof", dry: "1", code: 2,
			tools: map[string]string{"aerolvm": read("aerolvm"), "envbox-seal": "#!/bin/sh\ncase \"$1\" in -new-key) echo cHVi ;; -open) exit 1 ;; *) cat > /dev/null; echo Ym94 ;; esac\n"},
			want:  []string{seal + "FAILED", bad}},
		{name: "a box that opens to something else", steps: "conf-proof", dry: "1", code: 2,
			tools: map[string]string{"aerolvm": read("aerolvm"), "envbox-seal": "#!/bin/sh\ncase \"$1\" in -new-key) echo cHVi ;; -open) echo '{\"env\":{}}' ;; *) cat > /dev/null; echo Ym94 ;; esac\n"},
			want:  []string{seal + "FAILED", "the box opened to something else", bad}},
		{name: "no envbox-seal", steps: "conf-proof", dry: "1", code: 2, tools: map[string]string{"aerolvm": read("aerolvm")},
			want: []string{seal + "FAILED", "has no envbox-seal", bad}},
		{name: "an aerolvm that does not run", steps: "kvm-verify", dry: "1", code: 2,
			tools: map[string]string{"aerolvm": "#!/bin/sh\nexit 1\n"}, want: []string{cli + "FAILED", bad}},
		{name: "a SigV2 link", steps: "conf-proof", dry: "1", code: 2,
			extra: "KIT_PY=sigv2\nsigv2() { echo 'https://aerol-itest-m2e-preflight.s3.amazonaws.com/m2e/preflight?AWSAccessKeyId=AKIAM2EPREFLIGHT0000&Signature=x&Expires=1'; }\n",
			want:  []string{link + "FAILED", "made no SigV4 virtual-host link", bad}},
		{name: "n1-stats.py reads nothing", steps: "nitro-n1", dry: "1", code: 2, extra: "K8S=$sd/k8s\n",
			want: []string{n1 + "FAILED", "n1-stats.py read the sample wrong", bad}},
		{name: "cost.py fails", steps: "kvm-features", dry: "1", code: 2, extra: "COST=(false)\n", want: []string{cost + "FAILED", bad}},
		{name: "credentials that end before the run", steps: "kms-up", dry: "0", code: 2,
			extra: "aws() { [[ \"$*\" == 'configure export-credentials --format process' ]] && echo " + shellQuote(expiry(10*time.Minute)) + "; }\n",
			want:  []string{creds + "FAILED", "the AWS credentials expire in ", "start a longer session", bad}},
		{name: "credentials that outlast the run", steps: "kms-up", dry: "0", code: 0,
			extra: "aws() { [[ \"$*\" == 'configure export-credentials --format process' ]] && echo " + shellQuote(expiry(10*time.Hour)) + "; }\n",
			want:  []string{creds + "ok (the AWS credentials last "}},
		{name: "keys that do not expire", steps: "conf-proof", dry: "0", code: 0,
			extra: "aws() { [[ \"$*\" == 'configure export-credentials --format process' ]] && echo '{\"AccessKeyId\": \"AKIAEXAMPLEKEYID0000\", \"SecretAccessKey\": \"SECRET-NEVER-PRINTED\"}'; }\n",
			want:  []string{creds + "ok (keys that do not expire"}},
		{name: "no credentials", steps: "kms-up", dry: "0", code: 2, extra: "aws() { return 255; }\n",
			want: []string{creds + "FAILED", "read no credentials", bad}},
		// Cleanup and the plan alone: nothing is tried, so nothing can stop them.
		{name: "down alone", steps: "down", dry: "1", code: 0, tools: map[string]string{}, not: []string{"SAY preflight"}},
		{name: "teardown, the estimate and final", steps: "estimate final teardown", dry: "0", code: 0, tools: map[string]string{}, extra: "COST=(false)\n",
			not: []string{"SAY preflight"}},
		// A step that uses none of the kit's own tools.
		{name: "a step with no tool of its own", steps: "kvm-features", dry: "1", code: 0, tools: map[string]string{},
			want: []string{cmds + "ok", cost + "ok"}, not: []string{n1, cli, seal, link, creds}},
		// An older invocation's binary in the run's folder is replaced.
		{name: "an older binary is not used", steps: "conf-proof", dry: "1", code: 0,
			extra: "printf '#!/bin/sh\\nexit 1\\n' > \"$sd/envbox-seal\"; chmod +x \"$sd/envbox-seal\"\n", want: []string{seal + "ok"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			dir := good
			if tc.tools != nil {
				dir = t.TempDir()
				for n, body := range tc.tools {
					mustWrite(t, filepath.Join(dir, n), body)
					if err := os.Chmod(filepath.Join(dir, n), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
			// A kit folder whose n1-stats.py prints nothing (the one case's K8S).
			if err := os.MkdirAll(filepath.Join(sd, "k8s", "m4"), 0o755); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(sd, "k8s", "m4", "n1-stats.py"), "print('')\n")
			pre := m2ePreflightPre(t, sd, tc.dry, tc.steps, "kvm,nitro,confidential") + "M2E_PREBUILT=" + shellQuote(dir) +
				"\nKIT_PY=" + shellQuote(m2eStubPython(t)) + "\n" + tc.extra
			out, code := m2eFuncs(t, pre, m2ePreflightFns, "local_preflight\necho DONE")
			if code != tc.code {
				t.Fatalf("exit %d, want %d:\n%s", code, tc.code, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			for _, w := range append(tc.not, "SECRET-NEVER-PRINTED", "TOKEN-NEVER-PRINTED") {
				if strings.Contains(out, w) {
					t.Errorf("output has %q:\n%s", w, out)
				}
			}
			if tc.name == "an older binary is not used" {
				if err := exec.Command(filepath.Join(sd, "envbox-seal"), "-new-key", filepath.Join(sd, "k")).Run(); err != nil {
					t.Errorf("the run's envbox-seal is still the older one: %v", err)
				}
			}
		})
	}
}

// A dry run runs the preflight for real and fails where a paid run would:
// on an envbox-seal that does not work (run m2e-1208a), and on a python with
// no boto3 (run m2e-1207b). down alone still runs, preflight or not.
func TestM2EKSDryRunRunsThePreflight(t *testing.T) {
	root := m2eKit(t)
	broken := t.TempDir()
	for n, body := range map[string]string{
		"envbox-seal": "#!/bin/sh\necho 'envbox-seal: import cycle not allowed' >&2\nexit 1\n",
		"aerolvm":     "#!/bin/sh\necho dev\n",
	} {
		mustWrite(t, filepath.Join(broken, n), body)
		if err := os.Chmod(filepath.Join(broken, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	noBoto3 := filepath.Join(t.TempDir(), "python-without-boto3")
	mustWrite(t, noBoto3, "#!/bin/sh\ncase \"$*\" in *'import boto3'*) exit 1 ;; esac\nexec python3 \"$@\"\n")
	if err := os.Chmod(noBoto3, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		env  []string
		args []string
		code int
		want string
	}{
		{"a good dry run", []string{"DRY_RUN=1"}, []string{"m2t-ok", "confidential"}, 0, "preflight: envbox-seal (conf-proof's sealed env): ok"},
		{"an envbox-seal that does not work", []string{"DRY_RUN=1", "M2E_PREBUILT=" + broken}, []string{"m2t-seal", "confidential"}, 2,
			"the local preflight failed (above): a tool a planned step uses does not work on this machine; nothing was started"},
		{"a python with no boto3", []string{"DRY_RUN=1", "AEROL_PYTHON=" + noBoto3}, []string{"m2t-py", "confidential"}, 2,
			"the confidential phase's KMS helpers run on " + noBoto3 + ", which has no boto3"},
		{"down alone, with a broken tool", []string{"DRY_RUN=1", "M2E_PREBUILT=" + broken}, []string{"m2t-down", "down"}, 0, "cluster.sh down m2t-down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code, calls := m2eRun(t, root, nil, tc.env, tc.args...)
			if code != tc.code || !strings.Contains(out, tc.want) || calls != "" {
				t.Fatalf("exit %d (want %d), calls %q; want %q in:\n%s", code, tc.code, calls, tc.want, out)
			}
			if tc.code != 0 && strings.Contains(out, "cluster.sh") {
				t.Errorf("the refused dry run went on to the steps:\n%s", out)
			}
			if tc.name == "down alone, with a broken tool" && strings.Contains(out, "preflight:") {
				t.Errorf("down ran the preflight:\n%s", out)
			}
		})
	}
}

// Nothing is built mid-run: seal_env and cli run what the preflight built,
// and without it they fail saying so, building nothing. Only the
// preflight's two build commands build, and with no build tag.
func TestM2EKSNothingIsBuiltMidRun(t *testing.T) {
	bin := t.TempDir()
	mustWrite(t, filepath.Join(bin, "go"), "#!/bin/sh\necho \"go $*\" >> \"$GO_CALLS\"\nexit 1\n")
	if err := os.Chmod(filepath.Join(bin, "go"), 0o755); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(t.TempDir(), "go-calls")
	got, out := m2eProof(t, "export GO_CALLS="+shellQuote(calls)+"\nPATH="+shellQuote(bin)+":$PATH\n"+
		`if out="$(seal_env pub arn sha256:0 o '[]' < /dev/null 2>&1)"; then result INFO seal "$out"; else result INFO seal-failed "$out"; fi
if out="$(cli version 2>&1)"; then result INFO cli "$out"; else result INFO cli-failed "$out"; fi`)
	for _, w := range []string{"INFO seal-failed seal_env: no ", "/envbox-seal: the preflight builds it before anything is paid for",
		"INFO cli-failed cli: no ", "/aerolvm: the preflight builds it before anything is paid for"} {
		if !strings.Contains(got, w) {
			t.Errorf("results lack %q:\n%s\n%s", w, got, out)
		}
	}
	if b, _ := os.ReadFile(calls); len(b) != 0 {
		t.Errorf("a step built something mid-run: %s", b)
	}
	src := readRepoFile(t, "integration-tests", "k8s", "m2-eks", "proof.sh")
	if n := strings.Count(src, "go build"); n != 2 {
		t.Errorf("proof.sh has %d go builds, want the preflight's two (envbox_seal_build, aerolvm_build)", n)
	}
	if regexp.MustCompile(`go build[^\n]*-tags`).MatchString(src) {
		t.Error("proof.sh builds with a build tag: -tags ignore also builds the standard library's ignored generators")
	}
	for _, fn := range []string{"envbox_seal_build", "aerolvm_build"} {
		if !strings.Contains(shellFunc(t, "m2-eks/proof.sh", fn), "go build -o \"$sd/") {
			t.Errorf("%s does not build into the run's folder", fn)
		}
	}
}

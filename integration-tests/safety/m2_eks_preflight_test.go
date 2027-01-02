package safety

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
// (M2E_PREBUILT): the real envbox-seal, aerolvm-netprobe and walcore (for
// the workers and for this machine), built once for the whole package, and
// an aerolvm stand-in that only answers version (a build of the CLI in each
// test would cost minutes). TestMain removes the folder.
var m2ePrebuiltOnce struct {
	sync.Once
	dir string
	err error
}

func TestMain(m *testing.M) {
	// The stub kubectl runs this binary as its redactor (eksStubRedact).
	if os.Getenv(eksStubRedactEnv) == "1" {
		os.Exit(eksStubRedactMain(os.Stdin, os.Stdout))
	}
	code := m.Run()
	if d := m2ePrebuiltOnce.dir; d != "" {
		_ = os.RemoveAll(d)
	}
	if p := eksRealCLIOnce.path; p != "" {
		_ = os.RemoveAll(filepath.Dir(p))
	}
	if d := eksTestKeyOnce.dir; d != "" {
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
		// The real probe too: pf_netprobe runs it on loopback.
		cmd = exec.Command("go", "build", "-o", filepath.Join(dir, "aerolvm-netprobe"), "./cmd/aerolvm-netprobe")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			m2ePrebuiltOnce.err = fmt.Errorf("go build ./cmd/aerolvm-netprobe: %v\n%s", err, out)
			return
		}
		// walcore, as walcore_build and walcore_host_build make it: for
		// the workers (linux/amd64) and for this machine, which
		// pf_kvm_diag runs on a real file; and for linux/arm64, a 64-bit
		// ELF program of the wrong kind for the preflight's check.
		for name, env := range map[string][]string{"walcore": {"GOOS=linux", "GOARCH=amd64"}, "walcore-host": nil,
			"walcore-linux-arm64": {"GOOS=linux", "GOARCH=arm64"}} {
			cmd = exec.Command("go", "build", "-trimpath", "-o", filepath.Join(dir, name), "./integration-tests/k8s/m2-eks/walcore")
			cmd.Dir = root
			cmd.Env = append(append(os.Environ(), "CGO_ENABLED=0"), env...)
			if out, err := cmd.CombinedOutput(); err != nil {
				m2ePrebuiltOnce.err = fmt.Errorf("go build walcore (%s): %v\n%s", name, err, out)
				return
			}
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

// m2ePreflightEnv is the seam m2eRun gives a run: the python above, and
// for a dry run the prebuilt tools (a paid run refuses M2E_PREBUILT).
func m2ePreflightEnv(t *testing.T, env []string) []string {
	t.Helper()
	out := []string{"AEROL_PYTHON=" + m2eStubPython(t)}
	for _, e := range env {
		if e == "DRY_RUN=1" {
			out = append(out, "M2E_PREBUILT="+m2ePrebuilt(t))
		}
	}
	return out
}

// m2ePreflightFns are local_preflight and its checks, from m2-eks.sh.
var m2ePreflightFns = []string{"local_preflight", "pf_planned", "pf_try", "pf_commands", "pf_cost", "pf_n1_stats", "pf_get",
	"pf_aerolvm", "pf_envbox_seal", "pf_netprobe", "pf_presign", "pf_credentials", "mins_until"}

// m2ePreflightPre is the world local_preflight runs in: the run's settings,
// the planned steps and phases, cost.py as m2-eks.sh runs it, the real
// mask, and proof.sh's build, seal and presign helpers.
func m2ePreflightPre(t *testing.T, sd, dry, steps, phases string) string {
	t.Helper()
	pre := "sd=" + shellQuote(sd) + "\ndry=" + dry + "\nsteps=(" + steps + ")\nphases=" + phases + "\nREGION=us-east-1\nHERE=" + shellQuote(k8sFile(t, "m2-eks")) + "\n" +
		"K8S=" + shellQuote(k8sFile(t)) + "\nCOST=(python3 -I " + shellQuote(k8sFile(t, "m2-eks", "cost.py")) +
		" --scope all --workers 3 --system 2 --system-type m7i.xlarge --kvm-type m8i.xlarge --nitro-type m7i.xlarge)\n" +
		shellFunc(t, "m1/m1-lib.sh", "masked") + shellFunc(t, "m1/m1-lib.sh", "bounded") + `say() { echo "SAY $*"; }
bad() { echo "BAD $*"; exit 2; }
`
	for _, fn := range []string{"seal_with", "envbox_seal_build", "aerolvm_build", "netprobe_build", "walcore_build", "walcore_host_build", "sha256_hex", "presign_link"} {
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
		"SAY preflight: aerolvm-netprobe (conf-wall's probe): ok (one run on loopback: a listener answered, port 1 refused, a silent UDP port timed out, no NSM here (no document); the program exited after its run)",
		"SAY preflight: a SigV4 PUT link (conf-proof's presign): ok", "SAY preflight: AWS credentials that outlast the run: ok (dry-run:"} {
		if !strings.Contains(out, w) {
			t.Errorf("the preflight lacks %q:\n%s", w, out)
		}
	}
	for _, f := range []string{"envbox-seal", "aerolvm", "aerolvm-netprobe"} {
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
		probe = "SAY preflight: aerolvm-netprobe (conf-wall's probe): "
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
		prebuilt                bool              // M2E_PREBUILT in a paid run (a dry run always has it)
		code                    int
		want, not               []string
	}{
		{name: "every tool works", steps: "kvm-n1 conf-verify conf-proof", dry: "1", code: 0,
			want: []string{cmds + "ok", cost + "ok", n1 + "ok", cli + "ok", seal + "ok", probe + "ok (one run on loopback: a listener answered, port 1 refused, a silent UDP port timed out, no NSM here (no document); the program exited after its run)", link + "ok", creds + "ok"}},
		{name: "a probe that does not run", steps: "conf-proof", dry: "1", code: 2,
			tools: map[string]string{"aerolvm": read("aerolvm"), "envbox-seal": read("envbox-seal"), "aerolvm-netprobe": "#!/bin/sh\necho 'aerolvm-netprobe: exec format error' >&2\nexit 1\n"},
			want:  []string{seal + "ok", probe + "FAILED", "no answer from the probe on port", bad}},
		// A probe that runs, but reads the loopback wrong, or answers with
		// a document where there is no NSM: the preflight must refuse both.
		// The honest fake is the control: it is what the checks accept.
		{name: "a fake probe that reads right", steps: "conf-proof", dry: "1", code: 0,
			tools: map[string]string{"aerolvm": read("aerolvm"), "envbox-seal": read("envbox-seal"), "aerolvm-netprobe": fakeNetprobe("honest")},
			want:  []string{probe + "ok (one run on loopback"}},
		{name: "a probe that reads the silent port as an answer", steps: "conf-proof", dry: "1", code: 2,
			tools: map[string]string{"aerolvm": read("aerolvm"), "envbox-seal": read("envbox-seal"), "aerolvm-netprobe": fakeNetprobe("misread")},
			want:  []string{probe + "FAILED", "the probe read the loopback wrong", bad}},
		{name: "a probe that gives a document with no NSM", steps: "conf-proof", dry: "1", code: 2,
			tools: map[string]string{"aerolvm": read("aerolvm"), "envbox-seal": read("envbox-seal"), "aerolvm-netprobe": fakeNetprobe("document")},
			want:  []string{probe + "FAILED", "the answer is not one with no NSM", bad}},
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
			extra: m2eNoAWSEnv + "aws() { [[ \"$*\" == 'configure export-credentials --format process' ]] && echo " + shellQuote(expiry(10*time.Minute)) + "; }\n",
			want:  []string{creds + "FAILED", "the AWS credentials expire in ", "start a longer session", bad}},
		{name: "credentials that outlast the run", steps: "kms-up", dry: "0", code: 0,
			extra: m2eNoAWSEnv + "aws() { [[ \"$*\" == 'configure export-credentials --format process' ]] && echo " + shellQuote(expiry(10*time.Hour)) + "; }\n",
			want:  []string{creds + "ok (the AWS credentials last "}},
		{name: "keys that do not expire", steps: "kms-up", dry: "0", code: 0,
			extra: m2eNoAWSEnv + "aws() { [[ \"$*\" == 'configure export-credentials --format process' ]] && echo '{\"AccessKeyId\": \"AKIAEXAMPLEKEYID0000\", \"SecretAccessKey\": \"SECRET-NEVER-PRINTED\"}'; }\n",
			want:  []string{creds + "ok (keys that do not expire"}},
		{name: "no credentials", steps: "kms-up", dry: "0", code: 2, extra: m2eNoAWSEnv + "aws() { return 255; }\n",
			want: []string{creds + "FAILED", "read no credentials", bad}},
		// Cleanup and the plan alone: nothing is tried, so nothing can stop
		// them, a broken cost.py or a missing tool included.
		{name: "down alone", steps: "down", dry: "1", code: 0, tools: map[string]string{}, not: []string{"SAY preflight"}},
		// A paid run with M2E_PREBUILT set: cleanup alone runs; anything
		// else is refused before a tool is tried.
		{name: "teardown, the estimate and final", steps: "estimate final teardown", dry: "0", prebuilt: true, code: 0, tools: map[string]string{}, extra: "COST=(false)\n",
			not: []string{"SAY preflight", "BAD"}},
		{name: "kms-down alone", steps: "kms-down", dry: "0", prebuilt: true, code: 0, tools: map[string]string{}, extra: "COST=(false)\n", not: []string{"SAY preflight", "BAD"}},
		{name: "a pool off alone", steps: "nitro-off", dry: "0", prebuilt: true, code: 0, tools: map[string]string{}, extra: "COST=(false)\n", not: []string{"SAY preflight", "BAD"}},
		{name: "every cleanup step", steps: "kvm-off nitro-off conf-off kms-down final down", dry: "0", prebuilt: true, code: 0, tools: map[string]string{}, extra: "COST=(false)\n",
			not: []string{"SAY preflight", "BAD"}},
		{name: "a paid step with M2E_PREBUILT", steps: "kms-down kms-up", dry: "0", prebuilt: true, code: 2,
			want: []string{"BAD M2E_PREBUILT is for the kit's tests and dry runs; a paid run builds its own tools"}, not: []string{"SAY preflight"}},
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
			pre := m2ePreflightPre(t, sd, tc.dry, tc.steps, "kvm,nitro,confidential") + "KIT_PY=" + shellQuote(m2eStubPython(t)) + "\n" + tc.extra
			if tc.dry == "1" || tc.prebuilt {
				pre += "M2E_PREBUILT=" + shellQuote(dir) + "\n"
			}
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
// preflight's build commands build (envbox-seal, the CLI, the probe and
// walcore for the workers and for this machine), into the run's folder,
// and with no build tag.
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
	builds := []string{"envbox_seal_build", "aerolvm_build", "netprobe_build", "walcore_build", "walcore_host_build"}
	if n := strings.Count(src, "go build"); n != len(builds) {
		t.Errorf("proof.sh has %d go builds, want the preflight's %d (%s)", n, len(builds), strings.Join(builds, ", "))
	}
	if regexp.MustCompile(`go build[^\n]*-tags`).MatchString(src) {
		t.Error("proof.sh builds with a build tag: -tags ignore also builds the standard library's ignored generators")
	}
	for _, fn := range builds {
		// Each a one-line function whose build writes into $sd.
		if !regexp.MustCompile(`(?m)^` + fn + `\(\) \{ [^\n]*\bgo build( -[a-z]+(=('[^']*'|\S+))?)* -o "\$sd/`).MatchString(src) {
			t.Errorf("%s does not build into the run's folder", fn)
		}
	}
	// m1-lib.sh's verify builds the CLI for the M1 and M4 kits, never for
	// M2 (M1LIB_PREBUILT_ONLY=1): it fails, saying so, and builds nothing.
	lib := readRepoFile(t, "integration-tests", "k8s", "m1", "m1-lib.sh")
	verify := shellFunc(t, "m1/m1-lib.sh", "verify")
	if strings.Count(lib, "go build") != 1 || !strings.Contains(verify, "go build") ||
		strings.Index(verify, `"${M1LIB_PREBUILT_ONLY:-0}" == 1`) > strings.Index(verify, "go build") {
		t.Errorf("m1-lib.sh builds outside verify, or verify builds before its M1LIB_PREBUILT_ONLY check:\n%s", verify)
	}
	if !regexp.MustCompile(`(?m)^M1LIB_PREBUILT_ONLY=1$`).MatchString(readRepoFile(t, "integration-tests", "k8s", "m2-eks", "m2-eks.sh")) {
		t.Error("m2-eks.sh does not set M1LIB_PREBUILT_ONLY=1")
	}
	got, out = m2eProof(t, "export GO_CALLS="+shellQuote(calls)+"\nPATH="+shellQuote(bin)+":$PATH\nM1LIB_PREBUILT_ONLY=1\n"+
		`src_tree() { echo "$sd"; }; gw_up() { :; }; token_file() { echo /dev/null; }
verify conf`)
	if !strings.Contains(got, "FAIL verify-conf no aerolvm CLI in the run's folder: the preflight builds it before anything is paid for") {
		t.Errorf("verify with no CLI: %q\n%s", got, out)
	}
	if b, _ := os.ReadFile(calls); len(b) != 0 {
		t.Errorf("verify built the CLI mid-run: %s", b)
	}
}

// A step in conf_proof that fails ends the check (errexit stays on: the
// steps are called plainly, never "f || ..."), and check_exit then removes
// the canary, as it does for any check that ends.
func TestM2EKSConfProofKeepsErrexit(t *testing.T) {
	sealed := `EXEC_CODE=403 EXEC_BODY='{"error":"refused: this confidential sandbox'"'"'s profile is sealed"}'`
	got, out := m2eProof(t, sealed+"\n"+m2eConfStub+shellFunc(t, "m2-eks/m2-eks.sh", "check_exit")+`lift_cordons() { :; }
owner() { false; }
set +e
( set -e; trap check_exit EXIT; conf_proof )
rc=$?
set -e
result INFO rc "$rc"
result INFO canary "$([[ -e "$sd/kms/canary" ]] && echo left || echo gone)"`)
	if !strings.Contains(got, "INFO canary gone") || strings.Contains(got, "INFO rc 0") || strings.Contains(got, "conf-move-disk") {
		t.Errorf("a failing step did not end the check, or left the canary: %q\n%s", got, out)
	}
	if !strings.Contains(got, "PASS conf-stop-start ") {
		t.Errorf("the steps before the failing one did not run: %q", got)
	}
	if strings.Contains(shellFunc(t, "m2-eks/proof.sh", "conf_proof"), "||") {
		t.Error("conf_proof calls its steps with ||, which turns errexit off inside them")
	}
}

// The audit is read whole: a page holds 100 by default, oldest first, so a
// moved sandbox's new records can be on a later page. audit_read asks for
// 1000 a page and follows next_cursor, URL-encoded.
func TestM2EKSAuditReadsEveryPage(t *testing.T) {
	got, out := m2eProof(t, `api() {
  echo "API $1 $2" >> "$sd/api.log"
  local a='"kind":"guest_attestation","reason":"verified","result":"success","node_id":"w1"' r='"kind":"identity.token_issued","reason":"release=attested","result":"success","node_id":"w1"'
  case "$2" in
    *"/audit?limit=1000&cursor=c%2F1%2B%3D") echo 200; echo '{"events":[{"event_id":"e5","kind":"guest_attestation","reason":"verified","result":"success","node_id":"w2"},{"event_id":"e6","kind":"identity.token_issued","reason":"release=attested","result":"success","node_id":"w2"}]}' ;;
    *"/audit?limit=1000") echo 200; echo "{\"events\":[{\"event_id\":\"e1\",$a},{\"event_id\":\"e2\",$a},{\"event_id\":\"e3\",$r},{\"event_id\":\"e4\",$r}],\"coverage\":{\"answered\":[\"w2\"],\"missing\":[\"w1\"],\"partial\":true},\"next_cursor\":\"c/1+=\"}" ;;
    *) echo 404; echo '{}' ;;
  esac
}
audited_on conf-move-release sb-e w2
audited conf-x sb-e 3
result INFO api "$(tr '\n' '|' < "$sd/api.log")"`)
	for _, w := range []string{"PASS conf-move-release sb-e on the target w2: 1 verified attestations, 1 tokens released after one there",
		"PASS conf-x sb-e: 3 verified attestations, 3 tokens released after one", "API GET /v1/sandboxes/sb-e/audit?limit=1000&cursor=c%2F1%2B%3D"} {
		if !strings.Contains(got, w) {
			t.Errorf("results lack %q:\n%s\n%s", w, got, out)
		}
	}
}

// m2eAuditPages is a stand-in audit API of PAGES pages, one record of each
// kind from w1 a page, each its own (event_id k-a, k-r; with DUP the same
// two on every page, as a server that sends a record again would; with
// DUPX the same two with a field that differs on each page); page
// W2AT (the last by default) also holds the target's (w2). Page k names
// "p<k>" as its next cursor (from page LOOP on, p1 again). Page FAILAT
// answers FAILCODE with FAILBODY instead.
// Every call goes to api.log; reads <what> counts them and starts again.
// A read past MAXCALLS calls (10) gets 599, so a read that would never end
// (a guard missing) fails its case at once instead of hanging it.
const m2eAuditPages = `say() { echo "SAY $*" >> "$sd/results"; }
api() {
  echo "API $2" >> "$sd/api.log"
  local k=1 c a r ev next
  if (( $(wc -l < "$sd/api.log") > ${MAXCALLS:-10} )); then echo 599; echo '{"error":"the fake API took too many calls"}'; return 0; fi
  c="${2##*cursor=}"
  [[ "$c" == "$2" ]] || k=$(( ${c#p} + 1 ))
  if [[ "$k" == "${FAILAT:-0}" ]]; then echo "$FAILCODE"; echo "$FAILBODY"; return 0; fi
  local id="$k" more="" wa wr
  [[ -z "${DUP:-}${DUPX:-}" ]] || id=dup
  [[ -z "${DUPX:-}" ]] || more=',"page":"'$k'"'
  a='{"event_id":"'$id'-a","kind":"guest_attestation","reason":"verified","result":"success","node_id":"w1"'$more'}'
  r='{"event_id":"'$id'-r","kind":"identity.token_issued","reason":"release=attested","result":"success","node_id":"w1"'$more'}'
  wa='{"event_id":"'$id'-wa","kind":"guest_attestation","reason":"verified","result":"success","node_id":"w2"'$more'}'
  wr='{"event_id":"'$id'-wr","kind":"identity.token_issued","reason":"release=attested","result":"success","node_id":"w2"'$more'}'
  ev="$a,$r"
  (( k != ${W2AT:-$PAGES} )) || ev+=",$wa,$wr"
  next="p$k"
  [[ -z "${LOOP:-}" || $k -lt $LOOP ]] || next=p1
  echo 200
  if (( k == 1 && k < PAGES )); then echo "{\"events\":[$ev],\"coverage\":{\"answered\":[\"w1\",\"w2\"]},\"next_cursor\":\"$next\"}"
  elif (( k < PAGES )); then echo "{\"events\":[$ev],\"next_cursor\":\"$next\"}"
  else echo "{\"events\":[$ev]}"; fi
}
reads() { result INFO "reads-$1" "$(wc -l < "$sd/api.log" | tr -d " ")"; tail -1 "$sd/api.log" | sed 's/^/LAST /' >> "$sd/results"; : > "$sd/api.log"; }
`

// The audit read has no page cap: it follows next_cursor to the last page,
// as the SDKs do. A busy sandbox's log of 25 pages (25,000 records at 1000
// a page) is read whole, so the target's records on the last page count.
// The read stopped at 20 pages before this; a read of page 1 only finds
// one record of each.
func TestM2EKSAuditReadsPastTwentyPages(t *testing.T) {
	got, out := m2eProof(t, m2eAuditPages+`PAGES=25 MAXCALLS=30
audited conf-all sb-e 26; reads all
audited_on conf-move-release sb-e w2; reads on`)
	for _, w := range []string{
		"PASS conf-all sb-e: 26 verified attestations, 26 tokens released after one (want at least 26 of each)",
		"INFO reads-all 25",
		"LAST API /v1/sandboxes/sb-e/audit?limit=1000&cursor=p24",
		`PASS conf-move-release sb-e on the target w2: 1 verified attestations, 1 tokens released after one there (want at least 1 of each; the read's coverage {"answered":["w1","w2"]})`,
		"INFO reads-on 25",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("results lack %q:\n%s\n%s", w, got, out)
		}
	}
	if strings.Contains(got, "NOTE") || strings.Contains(got, "NOT-PROVEN") {
		t.Errorf("a whole read said it was cut short:\n%s", got)
	}
}

// A page that does not come back whole cuts the read short there: an
// answer other than 200 (no connection included), a body with no list of
// records, or a next cursor already read. Then the check is NOT-PROVEN,
// never PASS, even when the pages before it held enough: it grades the
// whole log or none of it. A NOTE says why. A move with no target worker
// still fails, as no record can be from it. A null list is an empty page,
// and a whole read that finds too few still fails.
func TestM2EKSAuditReadCutShortIsNotProven(t *testing.T) {
	for _, tc := range []struct {
		name, vars, check string
		want              []string
	}{
		{"a page answers 503 part way", `PAGES=5 FAILAT=3 FAILCODE=503 FAILBODY='{"error":"audit index incomplete:\n node w1 is still building it"}'`, "audited conf-x sb-e 1",
			[]string{"NOT-PROVEN conf-x sb-e: 2 verified attestations, 2 tokens released after one (want at least 1 of each); the audit read was cut short (page 3 answered 503: audit index incomplete: node w1 is still building it), and the records after it were not read",
				"SAY NOTE: conf-x: the audit read was cut short (page 3 answered 503: audit index incomplete: node w1 is still building it); the records after it were not read", "INFO reads-x 3"}},
		{"no connection", `PAGES=5 FAILAT=1 FAILCODE=000 FAILBODY='{"error":"no port-forward"}'`, "audited_on conf-move-release sb-e w2",
			[]string{"NOT-PROVEN conf-move-release sb-e on the target w2: 0 verified attestations, 0 tokens released after one there (want at least 1 of each; the read's coverage {}); the audit read was cut short (page 1 answered 000: no port-forward)", "INFO reads-x 1"}},
		{"a page that is not JSON", `PAGES=5 FAILAT=2 FAILCODE=200 FAILBODY='<html>bad gateway</html>'`, "audited conf-x sb-e 1",
			[]string{"NOT-PROVEN conf-x sb-e: 1 verified attestations, 1 tokens released after one (want at least 1 of each); the audit read was cut short (page 2 answered 200 with no list of records)", "INFO reads-x 2"}},
		{"a page whose records are no list", `PAGES=5 FAILAT=2 FAILCODE=200 FAILBODY='{"events":"x"}'`, "audited conf-x sb-e 1",
			[]string{"(page 2 answered 200 with no list of records)", "INFO reads-x 2"}},
		{"an error page with no error text", `PAGES=5 FAILAT=2 FAILCODE=502 FAILBODY='<html>bad gateway</html>'`, "audited conf-x sb-e 1",
			[]string{"cut short (page 2 answered 502), and the records after it were not read"}},
		{"a cursor that loops", `PAGES=50 LOOP=2`, "audited conf-x sb-e 1",
			[]string{"NOT-PROVEN conf-x sb-e: 2 verified attestations, 2 tokens released after one (want at least 1 of each); the audit read was cut short (page 2 named a next cursor already read)", "INFO reads-x 2"}},
		// c1, c2, then c1 again: every cursor read is kept, not only the last.
		{"a cursor that comes back after another", `PAGES=50 LOOP=3`, "audited conf-x sb-e 1",
			[]string{"NOT-PROVEN conf-x sb-e: 3 verified attestations, 3 tokens released after one (want at least 1 of each); the audit read was cut short (page 3 named a next cursor already read)", "INFO reads-x 3"}},
		// The target's records on page 1, then a failed page: the move's
		// check is NOT-PROVEN, never PASS, though it found what it needs.
		{"a page fails after the target's records", `PAGES=5 W2AT=1 FAILAT=2 FAILCODE=503 FAILBODY='{"error":"busy"}'`, "audited_on conf-move-release sb-e w2",
			[]string{`NOT-PROVEN conf-move-release sb-e on the target w2: 1 verified attestations, 1 tokens released after one there (want at least 1 of each; the read's coverage {"answered":["w1","w2"]}); the audit read was cut short (page 2 answered 503: busy)`, "INFO reads-x 2"}},
		// The same records sent again under new cursors count once.
		{"records sent again count once", `PAGES=3 DUP=1`, "audited conf-x sb-e 3",
			[]string{"FAIL conf-x sb-e: 2 verified attestations, 2 tokens released after one (want at least 3 of each)", "INFO reads-x 3"}},
		// The same record again with a field more: one event ID, one record.
		{"a record sent again with a field more counts once", `PAGES=3 DUPX=1`, "audited conf-x sb-e 3",
			[]string{"FAIL conf-x sb-e: 2 verified attestations, 2 tokens released after one (want at least 3 of each)", "INFO reads-x 3"}},
		// A read that runs past its time limit (AUDIT_MAX_SECONDS, 900 in a
		// run; 0 here) is cut short too.
		{"a read past its time limit", `PAGES=5 AUDIT_MAX_SECONDS=0`, "audited conf-x sb-e 1",
			[]string{"the audit read was cut short (read 1 pages in ", "s and the log had not ended)", "INFO reads-x 1"}},
		// A server that names a new cursor on every page: the backstop ends the
		// read (AUDIT_MAX_PAGES, 10,000 in a run; 6 here).
		{"a log that never ends", `PAGES=1000000 AUDIT_MAX_PAGES=6`, "audited conf-x sb-e 1",
			[]string{"NOT-PROVEN conf-x sb-e: 6 verified attestations, 6 tokens released after one (want at least 1 of each); the audit read was cut short (read 6 pages and the log had not ended)", "INFO reads-x 6"}},
		{"a move with no target fails, cut short or not", `PAGES=5 FAILAT=1 FAILCODE=503 FAILBODY='{"error":"busy"}'`, `audited_on conf-move-none sb-e ""`,
			[]string{"FAIL conf-move-none sb-e has no target worker (the placement named no owner after the move), so no record can be from one"}},
		{"a whole read that finds too few fails", `PAGES=2`, "audited conf-x sb-e 5",
			[]string{"FAIL conf-x sb-e: 3 verified attestations, 3 tokens released after one (want at least 5 of each)", "INFO reads-x 2"}},
		{"a null list is an empty page", `PAGES=5 FAILAT=1 FAILCODE=200 FAILBODY='{"events":null}'`, "audited conf-x sb-e 1",
			[]string{"FAIL conf-x sb-e: 0 verified attestations, 0 tokens released after one (want at least 1 of each)", "INFO reads-x 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, out := m2eProof(t, m2eAuditPages+tc.vars+"\n"+tc.check+"; reads x")
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("results lack %q:\n%s\n%s", w, got, out)
				}
			}
			if strings.Contains(got, "PASS ") {
				t.Errorf("a read cut short, or too short, passed:\n%s", got)
			}
			if whole := !strings.Contains(got, "NOT-PROVEN") && !strings.Contains(tc.name, "no target"); whole == strings.Contains(got, "SAY NOTE") {
				t.Errorf("a NOTE for a whole read, or none for one cut short:\n%s", got)
			}
		})
	}
}

// m2eNoAWSEnv gives a credentials case its own empty home and none of this
// machine's AWS settings, so what it sees is the case's own.
const m2eNoAWSEnv = `export HOME="$sd/home"; mkdir -p "$HOME/.aws/sso/cache"
unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CONFIG_FILE AWS_SHARED_CREDENTIALS_FILE AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN M2E_CREDS_RENEW
unset M2E_CREDS_SOURCE AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_EC2_METADATA_DISABLED AWS_LOGIN_CACHE_DIRECTORY
`

// m2ePlannedMinutes is cost.py's planned minutes for the three phases, as
// m2ePreflightPre's COST runs it.
func m2ePlannedMinutes(t *testing.T) int {
	t.Helper()
	f := filepath.Join(t.TempDir(), "estimate.json")
	cmd := exec.Command("python3", "-I", k8sFile(t, "m2-eks", "cost.py"), "--phases", "kvm,nitro,confidential", "--scope", "all", "--workers", "3",
		"--system", "2", "--system-type", "m7i.xlarge", "--kvm-type", "m8i.xlarge", "--nitro-type", "m7i.xlarge", "--ceiling", "12", "--json", f)
	_ = cmd.Run()
	var est struct {
		Minutes int `json:"minutes"`
	}
	b, err := os.ReadFile(f)
	if err != nil || json.Unmarshal(b, &est) != nil || est.Minutes == 0 {
		t.Fatalf("cost.py gave no planned minutes: %v %s", err, b)
	}
	return est.Minutes
}

// m2eSSOCache is the SSO token cache file the CLI keeps for a session name
// or start URL (~/.aws/sso/cache/<sha1>.json).
func m2eSSOCache(key string) string {
	sum := sha1.Sum([]byte(key))
	return filepath.Join(".aws", "sso", "cache", hex.EncodeToString(sum[:])+".json")
}

// m2eLoginCache is the token cache file `aws login` keeps for a
// login_session, under its cache folder (~/.aws/login/cache, or
// AWS_LOGIN_CACHE_DIRECTORY): <sha256 of the session>.json.
func m2eLoginCache(dir, session string) string {
	sum := sha256.Sum256([]byte(session))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".json")
}

// m2eLoginToken is an `aws login` cached token, as the CLI writes it
// (customizations/login), without the fields named in drop.
func m2eLoginToken(drop ...string) string {
	tok := map[string]any{
		"accessToken":  map[string]string{"accessKeyId": "AKIAEXAMPLEKEYID0000", "secretAccessKey": "SECRET-NEVER-PRINTED", "sessionToken": "TOKEN-NEVER-PRINTED", "accountId": "ACCOUNT", "expiresAt": "2030-01-02T03:04:05Z"},
		"tokenType":    "urn:aws:params:oauth:token-type:access_token_sigv4",
		"clientId":     "arn:aws:signin:::devtools/same-device",
		"refreshToken": "REFRESH-NEVER-PRINTED",
		"idToken":      "ID-NEVER-PRINTED",
		"dpopKey":      "-----BEGIN EC PRIVATE KEY-----\nDPOP-NEVER-PRINTED\n-----END EC PRIVATE KEY-----\n",
	}
	for _, k := range drop {
		delete(tok, k)
	}
	b, _ := json.Marshal(tok)
	return string(b)
}

// A short expiry is judged by the credentials' kind: the CLI renews SSO
// (until its session ends, or with its refresh token), an `aws login`
// session with its refresh token, assume-role without MFA,
// credential_process and a container's credentials, so those pass with an
// INFO line; static session credentials (a token in the environment or the
// credentials file, an assume-role with MFA, a login with no refresh
// token) cannot renew, and a kind the preflight cannot tell is refused too.
// The instance's own credentials count only with M2E_CREDS_SOURCE=imds.
// M2E_CREDS_RENEW=1 overrides. The margin is the planned minutes x 1.25,
// and 30 more.
func TestM2EKSPreflightCredentials(t *testing.T) {
	needTools(t, "python3", "jq", "perl")
	mins := m2ePlannedMinutes(t)
	at := func(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339) }
	creds := func(exp string) string {
		return `{"Version": 1, "AccessKeyId": "AKIAEXAMPLEKEYID0000", "SecretAccessKey": "SECRET-NEVER-PRINTED", "SessionToken": "TOKEN-NEVER-PRINTED", "Expiration": "` + exp + `"}`
	}
	const (
		short    = 10 * time.Minute
		startURL = "https://example.awsapps.com/start"
		ok       = "SAY preflight: AWS credentials that outlast the run: ok ("
		failed   = "SAY preflight: AWS credentials that outlast the run: FAILED"
	)
	envSession := "export AWS_ACCESS_KEY_ID=AKIAEXAMPLEKEYID0000 AWS_SECRET_ACCESS_KEY=SECRET-NEVER-PRINTED AWS_SESSION_TOKEN=TOKEN-NEVER-PRINTED\n"
	fileSession := map[string]string{".aws/credentials": "[default]\naws_access_key_id = AKIAEXAMPLEKEYID0000\naws_secret_access_key = SECRET-NEVER-PRINTED\naws_session_token = TOKEN-NEVER-PRINTED\n"}
	ssoProfile := map[string]string{".aws/config": "[profile corp]\nsso_start_url = " + startURL + "\nsso_region = us-east-1\nsso_account_id = ACCOUNT\nsso_role_name = Dev\n"}
	withCache := func(files map[string]string, key, body string) map[string]string {
		out := map[string]string{m2eSSOCache(key): body}
		for k, v := range files {
			out[k] = v
		}
		return out
	}
	// A role (AWS_PROFILE=run) and its source: the CLI assumes the role
	// again only while the source works, so the source is judged.
	role := func(config, credentials string) map[string]string {
		files := map[string]string{".aws/config": "[profile run]\nrole_arn = arn:aws:iam::ACCOUNT:role/run\n" + config}
		if credentials != "" {
			files[".aws/credentials"] = credentials
		}
		return files
	}
	ssoSource := "source_profile = sso-base\n[profile sso-base]\nsso_session = corp\nsso_account_id = ACCOUNT\nsso_role_name = Dev\n[sso-session corp]\nsso_start_url = " + startURL + "\nsso_region = us-east-1\n"
	const runProfile = "export AWS_PROFILE=run\n"
	for _, tc := range []struct {
		name   string
		expiry time.Duration
		exp    string // the Expiration as given, when not now + expiry
		env    string
		files  map[string]string // under HOME
		code   int
		want   string
	}{
		{"static session credentials in the environment", short, "", envSession, nil, 2, "they cannot renew themselves (env-session): start a longer session"},
		{"a session token in the credentials file", short, "", "", fileSession, 2, "they cannot renew themselves (file-session)"},
		{"an assume-role profile with MFA", short, "", "export AWS_PROFILE=dev\n",
			map[string]string{".aws/config": "[profile dev]\nrole_arn = arn:aws:iam::ACCOUNT:role/dev\nsource_profile = base\nmfa_serial = arn:aws:iam::ACCOUNT:mfa/me\n[profile base]\ncredential_process = /bin/true\n"}, 2,
			"they cannot renew themselves (assume-role-mfa)"},
		{"credential_process", short, "", "export AWS_PROFILE=p\n", map[string]string{".aws/config": "[profile p]\ncredential_process = /bin/true\n"}, 0,
			"but the CLI renews them (process)"},
		{"an SSO session that outlasts the run", short, "", "export AWS_PROFILE=corp\n",
			withCache(ssoProfile, startURL, `{"startUrl": "`+startURL+`", "expiresAt": "`+at(20*time.Hour)+`", "accessToken": "TOKEN-NEVER-PRINTED"}`), 0,
			ok + "INFO: SSO credentials (sso), renewed by the CLI until the SSO session ends in "},
		{"an SSO session that ends first", short, "", "export AWS_PROFILE=corp\n",
			withCache(ssoProfile, startURL, `{"startUrl": "`+startURL+`", "expiresAt": "`+at(40*time.Minute)+`", "accessToken": "TOKEN-NEVER-PRINTED"}`), 2,
			"the SSO session ends in "},
		// A refresh token renews until the session ends, and the cache does
		// not say when that is.
		{"an SSO session with a refresh token", short, "", "export AWS_PROFILE=corp\n",
			withCache(map[string]string{".aws/config": "[profile corp]\nsso_session = corp-sso\nsso_account_id = ACCOUNT\nsso_role_name = Dev\n[sso-session corp-sso]\nsso_start_url = " + startURL + "\nsso_region = us-east-1\n"},
				"corp-sso", `{"startUrl": "`+startURL+`", "expiresAt": "`+at(30*time.Minute)+`", "refreshToken": "REFRESH-NEVER-PRINTED", "accessToken": "TOKEN-NEVER-PRINTED"}`), 0,
			ok + "INFO: SSO credentials (sso-refresh) end in 9 minutes; the CLI renews them until the SSO session ends, which the SSO cache does not say (the run needs "},
		{"an SSO profile with no cached token", short, "", "export AWS_PROFILE=corp\n", ssoProfile, 0,
			ok + "INFO: SSO credentials (sso) end in 9 minutes; the CLI renews them until the SSO session ends, which the SSO cache does not have (the run needs "},
		{"a kind the preflight cannot tell", short, "", "export AWS_EC2_METADATA_DISABLED=true\n", nil, 2, "they cannot renew themselves (unknown)"},
		// With nothing in the profile or the environment, the CLI's last
		// source is the instance's metadata, which the preflight does not
		// call: refused, unless M2E_CREDS_SOURCE=imds says they come from it.
		{"maybe instance credentials", short, "", "", nil, 2,
			"no profile or environment setting gives them, so they may be this machine's instance credentials (EC2 instance metadata), which the CLI renews, but the preflight makes no network call to see (maybe-imds): if they are, set M2E_CREDS_SOURCE=imds; else start a longer session (if they do renew, set M2E_CREDS_RENEW=1)"},
		{"instance credentials, M2E_CREDS_SOURCE=imds", short, "", "export M2E_CREDS_SOURCE=imds\n", nil, 0,
			ok + "INFO: these credentials end in 9 minutes, but the CLI renews them (imds)"},
		{"M2E_CREDS_SOURCE=imds with a session in the environment", short, "", envSession + "export M2E_CREDS_SOURCE=imds\n", nil, 2, "they cannot renew themselves (env-session)"},
		{"a container's credentials", short, "", "export AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/x\n", nil, 0,
			ok + "INFO: these credentials end in 9 minutes, but the CLI renews them (container)"},
		// An `aws login` session renews with its refresh token until the
		// login session ends, which its cache does not say, as SSO does.
		{"an aws login session", short, "", "export AWS_PROFILE=l\n",
			map[string]string{".aws/config": "[profile l]\nlogin_session = s\n", m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken()}, 0,
			ok + "INFO: aws login credentials (login) end in 9 minutes; the CLI renews them with its refresh token until the login session ends (the run needs "},
		{"an aws login session with no refresh token", short, "", "export AWS_PROFILE=l\n",
			map[string]string{".aws/config": "[profile l]\nlogin_session = s\n", m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken("refreshToken")}, 2,
			"the aws login session's cache has no refresh token, so the CLI cannot renew them (login-no-refresh): sign in again (aws login), then run again (if they do renew, set M2E_CREDS_RENEW=1)"},
		{"a role over an aws login session", short, "", runProfile,
			map[string]string{".aws/config": "[profile run]\nrole_arn = arn:aws:iam::ACCOUNT:role/run\nsource_profile = l\n[profile l]\nlogin_session = s\n", m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken()}, 0,
			ok + "INFO: aws login credentials (assume-role/login) end in 9 minutes"},
		// Long-lived keys report no expiry; if they did, alone they renew nothing.
		{"long-lived keys that report an expiry", short, "", "", map[string]string{".aws/credentials": "[default]\naws_access_key_id = AKIAEXAMPLEKEYID0000\naws_secret_access_key = SECRET-NEVER-PRINTED\n"}, 2,
			"they cannot renew themselves (file)"},
		{"M2E_CREDS_RENEW=1", short, "", envSession + "export M2E_CREDS_RENEW=1\n", nil, 0, ok + "M2E_CREDS_RENEW=1: the credentials renew themselves"},
		// A role is judged by its source: the CLI assumes it again only while
		// the source works.
		{"a role over long-lived keys", short, "", runProfile,
			role("source_profile = base\n", "[base]\naws_access_key_id = AKIAEXAMPLEKEYID0000\naws_secret_access_key = SECRET-NEVER-PRINTED\n"), 0,
			ok + "INFO: these credentials end in 9 minutes, but the CLI assumes the role again with long-lived keys (assume-role/file)"},
		{"a role over a session token in the credentials file", short, "", runProfile,
			role("source_profile = sess\n", "[sess]\naws_access_key_id = AKIAEXAMPLEKEYID0000\naws_secret_access_key = SECRET-NEVER-PRINTED\naws_session_token = TOKEN-NEVER-PRINTED\n"), 2,
			"they cannot renew themselves (assume-role/file-session)"},
		{"a role over an SSO session that ends first", short, "", runProfile,
			withCache(role(ssoSource, ""), "corp", `{"startUrl": "`+startURL+`", "expiresAt": "`+at(40*time.Minute)+`", "accessToken": "TOKEN-NEVER-PRINTED"}`), 2,
			"the SSO session ends in 39 minutes (assume-role/sso)"},
		{"a role over an SSO session that outlasts the run", short, "", runProfile,
			withCache(role(ssoSource, ""), "corp", `{"startUrl": "`+startURL+`", "expiresAt": "`+at(20*time.Hour)+`", "accessToken": "TOKEN-NEVER-PRINTED"}`), 0,
			ok + "INFO: SSO credentials (assume-role/sso), renewed by the CLI until the SSO session ends in "},
		{"a role over a role over an SSO session that ends first", short, "", runProfile,
			withCache(role("source_profile = mid\n[profile mid]\nrole_arn = arn:aws:iam::ACCOUNT:role/mid\n"+ssoSource, ""),
				"corp", `{"startUrl": "`+startURL+`", "expiresAt": "`+at(40*time.Minute)+`", "accessToken": "TOKEN-NEVER-PRINTED"}`), 2,
			"(assume-role/assume-role/sso)"},
		{"a role over instance credentials", short, "", runProfile, role("credential_source = Ec2InstanceMetadata\n", ""), 0,
			ok + "INFO: these credentials end in 9 minutes, but the CLI renews them (assume-role/imds)"},
		{"a role over the environment, with no keys there", short, "", runProfile, role("credential_source = Environment\n", ""), 2,
			"they cannot renew themselves (assume-role/unknown)"},
		{"a role loop", short, "", runProfile, role("source_profile = other\n[profile other]\nrole_arn = arn:aws:iam::ACCOUNT:role/other\nsource_profile = run\n", ""), 2,
			"they cannot renew themselves (assume-role/assume-role/loop)"},
		// The CLI and the SSO cache always give a time zone; a time without
		// one could be any zone, so it is not read.
		{"an expiry with no time zone", 0, "2030-01-02T03:04:05", "", fileSession, 2,
			"the credentials' expiry was not read (a time with no time zone, which could be any zone): 2030-01-02T03:04:05"},
		{"an SSO session's end with no time zone", short, "", "export AWS_PROFILE=corp\n",
			withCache(ssoProfile, startURL, `{"startUrl": "`+startURL+`", "expiresAt": "2030-01-02T03:04:05", "accessToken": "TOKEN-NEVER-PRINTED"}`), 2,
			"the SSO session's end was not read (a time with no time zone, which could be any zone): 2030-01-02T03:04:05"},
		// The margin: the planned minutes are not enough; x 1.25, and 30 more.
		{"more than the planned minutes, less than the margin", time.Duration(mins+20) * time.Minute, "", "", fileSession, 2,
			fmt.Sprintf("and the run needs about %d (%d planned x 1.25, and 30 more)", mins*5/4+30, mins)},
		{"past the margin", time.Duration(mins*5/4+45) * time.Minute, "", "", fileSession, 0, ok + "the AWS credentials last "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp := tc.exp
			if exp == "" {
				exp = at(tc.expiry)
			}
			sd := t.TempDir()
			for rel, body := range tc.files {
				p := filepath.Join(sd, "home", rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, p, body)
			}
			pre := m2ePreflightPre(t, sd, "0", "kms-up", "kvm,nitro,confidential") + m2eNoAWSEnv + tc.env +
				"aws() { [[ \"$*\" == 'configure export-credentials --format process' ]] && echo " + shellQuote(creds(exp)) + "; }\n"
			out, code := m2eFuncs(t, pre, m2ePreflightFns, "local_preflight\necho DONE")
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d (want %d), want %q:\n%s", code, tc.code, tc.want, out)
			}
			if tc.code != 0 && !strings.Contains(out, failed) {
				t.Errorf("no FAILED line:\n%s", out)
			}
			for _, s := range []string{"SECRET-NEVER-PRINTED", "TOKEN-NEVER-PRINTED", "REFRESH-NEVER-PRINTED", "DPOP-NEVER-PRINTED", "ID-NEVER-PRINTED"} {
				if strings.Contains(out, s) {
					t.Errorf("a secret was printed (%s):\n%s", s, out)
				}
			}
		})
	}
}

// creds_kind.py reads the environment, the AWS config and credentials
// files and the SSO cache, in the CLI's order, and names the kind.
func TestM2EKSCredsKind(t *testing.T) {
	needTools(t, "python3")
	const url = "https://example.awsapps.com/start"
	for _, tc := range []struct {
		name  string
		env   []string
		files map[string]string
		want  string
	}{
		{"keys in the environment", []string{"AWS_ACCESS_KEY_ID=A", "AWS_SECRET_ACCESS_KEY=S"}, nil, "env"},
		{"a session in the environment", []string{"AWS_ACCESS_KEY_ID=A", "AWS_SECRET_ACCESS_KEY=S", "AWS_SESSION_TOKEN=T"}, nil, "env-session"},
		{"web identity in the environment", []string{"AWS_WEB_IDENTITY_TOKEN_FILE=/t", "AWS_ROLE_ARN=r"}, nil, "web-identity"},
		{"web identity in the profile", []string{"AWS_PROFILE=w"}, map[string]string{".aws/config": "[profile w]\nrole_arn = r\nweb_identity_token_file = /t\n"}, "web-identity"},
		{"assume-role with MFA", []string{"AWS_PROFILE=d"}, map[string]string{".aws/config": "[profile d]\nrole_arn = r\nsource_profile = b\nmfa_serial = m\n[profile b]\ncredential_process = x\n"}, "assume-role-mfa"},
		// A role is its source's kind, followed as botocore's AssumeRoleProvider
		// follows it.
		{"a role over an SSO session", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = sso-base\n[profile sso-base]\nsso_session = corp\n[sso-session corp]\nsso_start_url = " + url + "\n",
			m2eSSOCache("corp"): `{"expiresAt": "2030-01-02T03:04:05Z"}`}, "assume-role/sso 2030-01-02T03:04:05Z"},
		{"a role over an SSO refresh token", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = sso-base\n[profile sso-base]\nsso_session = corp\n[sso-session corp]\nsso_start_url = " + url + "\n",
			m2eSSOCache("corp"): `{"expiresAt": "2030-01-02T03:04:05Z", "refreshToken": "r"}`}, "assume-role/sso-refresh"},
		{"a role over a session token in the credentials file", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = sess\n",
			".aws/credentials": "[sess]\naws_access_key_id = A\naws_secret_access_key = S\naws_session_token = T\n"}, "assume-role/file-session"},
		{"a role over long-lived keys", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = base\n",
			".aws/credentials": "[base]\naws_access_key_id = A\naws_secret_access_key = S\n"}, "assume-role/file"},
		{"a role over keys in the config file", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = base\n[profile base]\naws_access_key_id = A\naws_secret_access_key = S\naws_session_token = T\n"}, "assume-role/file-session"},
		{"a role over credential_process", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = p\n[profile p]\ncredential_process = x\n"}, "assume-role/process"},
		{"a role over web identity", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = w\n[profile w]\nrole_arn = r2\nweb_identity_token_file = /t\n"}, "assume-role/web-identity"},
		{"a role over a role over SSO", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = mid\n[profile mid]\nrole_arn = r2\nsource_profile = s\n[profile s]\nsso_start_url = " + url + "\n",
			m2eSSOCache(url): `{"expiresAt": "2030-01-02T03:04:05Z"}`}, "assume-role/assume-role/sso 2030-01-02T03:04:05Z"},
		{"a role over a role with MFA", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = mid\n[profile mid]\nrole_arn = r2\nsource_profile = base\nmfa_serial = m\n[profile base]\ncredential_process = x\n"}, "assume-role/assume-role-mfa"},
		// A source with its own keys is those keys, its own role_arn or not.
		{"a source with keys and a role of its own", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = mid\n[profile mid]\nrole_arn = r2\nsource_profile = x\naws_access_key_id = A\naws_secret_access_key = S\n"}, "assume-role/file"},
		{"a role that names itself, with its own keys", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = run\naws_access_key_id = A\naws_secret_access_key = S\n"}, "assume-role/file"},
		{"a role that names itself, with no keys", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = run\n"}, "assume-role/loop"},
		{"a loop", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = a\n[profile a]\nrole_arn = r2\nsource_profile = b\n[profile b]\nrole_arn = r3\nsource_profile = a\n"}, "assume-role/assume-role/assume-role/loop"},
		{"a source that is not there", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = gone\n"}, "assume-role/unknown"},
		{"no source", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\n"}, "assume-role/unknown"},
		{"both sources", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = p\ncredential_source = Ec2InstanceMetadata\n[profile p]\ncredential_process = x\n"}, "assume-role/unknown"},
		{"instance credentials", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\ncredential_source = Ec2InstanceMetadata\n"}, "assume-role/imds"},
		{"container credentials", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\ncredential_source = EcsContainer\n"}, "assume-role/container"},
		{"a credential_source the CLI does not know", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\ncredential_source = Elsewhere\n"}, "assume-role/unknown"},
		{"the environment, no keys there", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\ncredential_source = Environment\n"}, "assume-role/unknown"},
		// The CLI reads the environment's keys before any profile.
		{"the environment, a session there", []string{"AWS_PROFILE=run", "AWS_ACCESS_KEY_ID=A", "AWS_SECRET_ACCESS_KEY=S", "AWS_SESSION_TOKEN=T"},
			map[string]string{".aws/config": "[profile run]\nrole_arn = r\ncredential_source = Environment\n"}, "env-session"},
		{"a chain of ten profiles", []string{"AWS_PROFILE=r0"}, map[string]string{".aws/config": m2eRoleChain(10)}, strings.Repeat("assume-role/", 9) + "file"},
		{"a chain of eleven profiles", []string{"AWS_PROFILE=r0"}, map[string]string{".aws/config": m2eRoleChain(11)}, strings.Repeat("assume-role/", 10) + "too-deep"},
		// botocore's SSOTokenLoader keys the cache by the session name when the
		// profile names one, even with a start URL beside it.
		{"SSO by session and start URL", []string{"AWS_PROFILE=s"}, map[string]string{".aws/config": "[profile s]\nsso_session = x\nsso_start_url = " + url + "\n[sso-session x]\nsso_start_url = " + url + "\n",
			m2eSSOCache("x"): `{"expiresAt": "2030-01-02T03:04:05Z"}`}, "sso 2030-01-02T03:04:05Z"},
		// The AWS CLI v2 reads AWS_PROFILE before AWS_DEFAULT_PROFILE (boto3
		// has the other order); the preflight reads the CLI.
		{"AWS_PROFILE first", []string{"AWS_PROFILE=p", "AWS_DEFAULT_PROFILE=k"}, map[string]string{".aws/config": "[profile p]\ncredential_process = x\n[profile k]\naws_access_key_id = A\naws_secret_access_key = S\n"}, "process"},
		{"AWS_DEFAULT_PROFILE alone", []string{"AWS_DEFAULT_PROFILE=k"}, map[string]string{".aws/config": "[profile p]\ncredential_process = x\n[profile k]\naws_access_key_id = A\naws_secret_access_key = S\n"}, "file"},
		{"SSO by start URL, cached", []string{"AWS_PROFILE=s"}, map[string]string{".aws/config": "[profile s]\nsso_start_url = " + url + "\n",
			m2eSSOCache(url): `{"expiresAt": "2030-01-02T03:04:05Z"}`}, "sso 2030-01-02T03:04:05Z"},
		{"SSO by session, refresh token", []string{"AWS_PROFILE=s"}, map[string]string{".aws/config": "[profile s]\nsso_session = x\n[sso-session x]\nsso_start_url = " + url + "\n",
			m2eSSOCache("x"): `{"expiresAt": "2030-01-02T03:04:05Z", "refreshToken": "r"}`}, "sso-refresh"},
		{"SSO, nothing cached", []string{"AWS_PROFILE=s"}, map[string]string{".aws/config": "[profile s]\nsso_start_url = " + url + "\n"}, "sso"},
		{"the default profile's keys", nil, map[string]string{".aws/credentials": "[default]\naws_access_key_id = A\naws_secret_access_key = S\n"}, "file"},
		{"a session in the credentials file", nil, map[string]string{".aws/credentials": "[default]\naws_access_key_id = A\naws_secret_access_key = S\naws_session_token = T\n"}, "file-session"},
		{"keys in the config file", []string{"AWS_PROFILE=k"}, map[string]string{".aws/config": "[profile k]\naws_access_key_id = A\naws_secret_access_key = S\n"}, "file"},
		{"credential_process", []string{"AWS_PROFILE=p"}, map[string]string{".aws/config": "[profile p]\ncredential_process = x\n"}, "process"},
		// An `aws login` profile renews with its cached refresh token, as an
		// SSO one does; without one it cannot. It comes after the credentials
		// file's keys and before credential_process.
		{"an aws login session", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = arn:aws:iam::ACCOUNT:user/me\n",
			m2eLoginCache(".aws/login/cache", "arn:aws:iam::ACCOUNT:user/me"): m2eLoginToken()}, "login"},
		{"an aws login session with no refresh token", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = arn:aws:iam::ACCOUNT:user/me\n",
			m2eLoginCache(".aws/login/cache", "arn:aws:iam::ACCOUNT:user/me"): m2eLoginToken("refreshToken")}, "login-no-refresh"},
		{"an aws login session with no DPoP key", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = arn:aws:iam::ACCOUNT:user/me\n",
			m2eLoginCache(".aws/login/cache", "arn:aws:iam::ACCOUNT:user/me"): m2eLoginToken("dpopKey")}, "login-no-refresh"},
		{"an aws login session with no client ID", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = arn:aws:iam::ACCOUNT:user/me\n",
			m2eLoginCache(".aws/login/cache", "arn:aws:iam::ACCOUNT:user/me"): m2eLoginToken("clientId")}, "login-no-refresh"},
		{"an aws login session with no access token", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = arn:aws:iam::ACCOUNT:user/me\n",
			m2eLoginCache(".aws/login/cache", "arn:aws:iam::ACCOUNT:user/me"): m2eLoginToken("accessToken")}, "login-no-refresh"},
		{"an aws login session, nothing cached", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = arn:aws:iam::ACCOUNT:user/me\n"}, "login-no-refresh"},
		{"an aws login session, another cache folder", []string{"AWS_PROFILE=l", "AWS_LOGIN_CACHE_DIRECTORY=$HOME/logins"}, map[string]string{".aws/config": "[profile l]\nlogin_session = s\n",
			m2eLoginCache("logins", "s"): m2eLoginToken(), m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken("refreshToken")}, "login"},
		// botocore expands variables in the folder's name itself
		// (get_login_token_cache_directory): ${HOME} reaches the script as
		// written (the harness swaps only $HOME), so the script must expand it.
		{"an aws login session, a cache folder named with ${HOME}", []string{"AWS_PROFILE=l", "AWS_LOGIN_CACHE_DIRECTORY=${HOME}/logins"}, map[string]string{".aws/config": "[profile l]\nlogin_session = s\n",
			m2eLoginCache("logins", "s"): m2eLoginToken(), m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken("refreshToken")}, "login"},
		{"the default profile's aws login session", nil, map[string]string{".aws/config": "[default]\nlogin_session = s\n", m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken()}, "login"},
		{"keys in the credentials file before a login", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = s\n",
			".aws/credentials": "[l]\naws_access_key_id = A\naws_secret_access_key = S\naws_session_token = T\n", m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken()}, "file-session"},
		{"a login before credential_process", []string{"AWS_PROFILE=l"}, map[string]string{".aws/config": "[profile l]\nlogin_session = s\ncredential_process = x\n",
			m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken("refreshToken")}, "login-no-refresh"},
		{"a role over an aws login session", []string{"AWS_PROFILE=run"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = l\n[profile l]\nlogin_session = s\n",
			m2eLoginCache(".aws/login/cache", "s"): m2eLoginToken()}, "assume-role/login"},
		// When the profile gives nothing, the CLI's last sources: a
		// container's credentials, then the instance's metadata, which only a
		// network call would show, so imds only with M2E_CREDS_SOURCE=imds.
		{"nothing", nil, nil, "maybe-imds"},
		{"nothing, M2E_CREDS_SOURCE=imds", []string{"M2E_CREDS_SOURCE=imds"}, nil, "imds"},
		{"nothing, another M2E_CREDS_SOURCE", []string{"M2E_CREDS_SOURCE=ec2"}, nil, "maybe-imds"},
		{"the default profile with only a region, M2E_CREDS_SOURCE=imds", []string{"M2E_CREDS_SOURCE=imds"}, map[string]string{".aws/config": "[default]\nregion = us-east-1\n"}, "imds"},
		{"a named profile with only a region, M2E_CREDS_SOURCE=imds", []string{"AWS_PROFILE=r", "M2E_CREDS_SOURCE=imds"}, map[string]string{".aws/config": "[profile r]\nregion = us-east-1\n"}, "imds"},
		{"a named profile that is not there, M2E_CREDS_SOURCE=imds", []string{"AWS_PROFILE=gone", "M2E_CREDS_SOURCE=imds"}, map[string]string{".aws/config": "[default]\nregion = us-east-1\n"}, "unknown"},
		{"the metadata service turned off", []string{"AWS_EC2_METADATA_DISABLED=TRUE", "M2E_CREDS_SOURCE=imds"}, nil, "unknown"},
		{"the metadata service not turned off", []string{"AWS_EC2_METADATA_DISABLED=false", "M2E_CREDS_SOURCE=imds"}, nil, "imds"},
		{"a session in the environment before M2E_CREDS_SOURCE=imds", []string{"AWS_ACCESS_KEY_ID=A", "AWS_SECRET_ACCESS_KEY=S", "AWS_SESSION_TOKEN=T", "M2E_CREDS_SOURCE=imds"}, nil, "env-session"},
		{"a profile's session before M2E_CREDS_SOURCE=imds", []string{"M2E_CREDS_SOURCE=imds"}, map[string]string{".aws/credentials": "[default]\naws_access_key_id = A\naws_secret_access_key = S\naws_session_token = T\n"}, "file-session"},
		{"a role over a profile that gives nothing, M2E_CREDS_SOURCE=imds", []string{"AWS_PROFILE=run", "M2E_CREDS_SOURCE=imds"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = base\n[profile base]\nregion = us-east-1\n"}, "assume-role/unknown"},
		{"a container's credentials", []string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/x"}, nil, "container"},
		{"a container's credentials by full URI, before M2E_CREDS_SOURCE=imds", []string{"AWS_CONTAINER_CREDENTIALS_FULL_URI=http://169.254.170.23/v1/credentials", "M2E_CREDS_SOURCE=imds"}, nil, "container"},
		{"a container's credentials, the variable empty", []string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI="}, nil, "container"},
		{"a profile's keys before a container's", []string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/x"}, map[string]string{".aws/credentials": "[default]\naws_access_key_id = A\naws_secret_access_key = S\naws_session_token = T\n"}, "file-session"},
		{"another config file", []string{"AWS_PROFILE=d", "AWS_CONFIG_FILE=$HOME/elsewhere"}, map[string]string{"elsewhere": "[profile d]\nrole_arn = r\nsource_profile = b\n[profile b]\ncredential_process = x\n"}, "assume-role/process"},
		{"another credentials file", []string{"AWS_PROFILE=run", "AWS_SHARED_CREDENTIALS_FILE=$HOME/keys"}, map[string]string{".aws/config": "[profile run]\nrole_arn = r\nsource_profile = base\n",
			"keys": "[base]\naws_access_key_id = A\naws_secret_access_key = S\n"}, "assume-role/file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			for rel, body := range tc.files {
				p := filepath.Join(home, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, p, body)
			}
			cmd := exec.Command("python3", "-I", k8sFile(t, "m2-eks", "creds_kind.py"))
			cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
			for _, e := range tc.env {
				cmd.Env = append(cmd.Env, strings.ReplaceAll(e, "$HOME", home))
			}
			out, err := cmd.Output()
			if err != nil || strings.TrimSpace(string(out)) != tc.want {
				t.Errorf("creds_kind.py = %q, %v; want %q", out, err, tc.want)
			}
		})
	}
}

// M2E_PREBUILT is for the kit's tests and dry runs: a paid run that spends
// builds its own tools, as an older envbox-seal or aerolvm passes the tries
// too. Cleanup and the estimate alone run with it set: cleanup always runs.
func TestM2EKSPrebuiltIsForTestsAndDryRuns(t *testing.T) {
	root := m2eKit(t)
	dir := m2ePrebuilt(t)
	const refused = "M2E_PREBUILT is for the kit's tests and dry runs; a paid run builds its own tools"
	out, code, calls := m2eRun(t, root, map[string]string{"aws": m2eNewAWS}, []string{"M2E_PREBUILT=" + dir}, "m2t-pre", "kvm")
	if code != 2 || !strings.Contains(out, refused) || calls != "" {
		t.Fatalf("a paid run took M2E_PREBUILT: exit %d, calls %q\n%s", code, calls, out)
	}
	if out, code, _ := m2eRun(t, root, nil, []string{"M2E_PREBUILT=" + dir}, "m2t-pre", "estimate", "all"); code != 0 || strings.Contains(out, refused) {
		t.Fatalf("the estimate with M2E_PREBUILT set: exit %d\n%s", code, out)
	}
	// down runs with it set: it gets as far as its AWS calls.
	out, code, calls = m2eRun(t, root, nil, []string{"M2E_PREBUILT=" + dir}, "m2t-pre", "down")
	if strings.Contains(out, refused) || strings.Contains(out, "nothing ran") || !strings.Contains(calls, "aws ") {
		t.Fatalf("down with M2E_PREBUILT set did not run: exit %d, calls %q\n%s", code, calls, out)
	}
	if out, code, _ := m2eRun(t, root, nil, []string{"DRY_RUN=1", "M2E_PREBUILT=" + dir}, "m2t-pre2", "confidential"); code != 0 {
		t.Fatalf("a dry run refused M2E_PREBUILT: exit %d\n%s", code, out)
	}
	if out, code, _ := m2eRun(t, root, nil, []string{"M2E_CREDS_RENEW=2"}, "m2t-pre3", "estimate", "all"); code != 2 || !strings.Contains(out, "M2E_CREDS_RENEW must be 0 or 1") {
		t.Fatalf("M2E_CREDS_RENEW=2 was taken: exit %d\n%s", code, out)
	}
}

// m2eRoleChain is a config of n profiles: r0 a role over r1, and so on, the
// last with long-lived keys.
func m2eRoleChain(n int) string {
	var b strings.Builder
	for i := 0; i < n-1; i++ {
		fmt.Fprintf(&b, "[profile r%d]\nrole_arn = r\nsource_profile = r%d\n", i, i+1)
	}
	fmt.Fprintf(&b, "[profile r%d]\naws_access_key_id = A\naws_secret_access_key = S\n", n-1)
	return b.String()
}

// fakeNetprobe is an aerolvm-netprobe for the preflight's one run on
// loopback, in python3: it serves /health and one POST /run, and answers
// the way mode says. "honest" answers as the real probe does on a machine
// with no NSM; "misread" reads the silent UDP port (the third try) as an
// answer; "document" answers with a document, which no NSM here could
// have made.
func fakeNetprobe(mode string) string {
	return `#!/usr/bin/env python3
import base64, http.server, json, sys
port = int(sys.argv[sys.argv.index("-port") + 1])
MODE = "` + mode + `"
done = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def answer(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        self.answer(b'{"ready":true}')
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        kinds = ["answered", "refused", "answered" if MODE == "misread" else "timed_out"]
        tries = [dict(t, kind=k, ms=1) for t, k in zip(req["targets"], kinds)]
        res = {"version": "fake", "self": {"port": port}, "tries": tries,
               "control": dict(req["control"], dns="skipped", tcp="answered")}
        ans = {"results": base64.b64encode(json.dumps(res).encode()).decode()}
        if MODE == "document":
            ans["document"] = base64.b64encode(b"a document").decode()
        else:
            ans["no_document"] = "no Nitro Security Module answered in this guest"
        self.answer(json.dumps(ans).encode())
        done.append(1)
s = http.server.HTTPServer(("0.0.0.0", port), H)
while not done:
    s.handle_request()
`
}

// kvm-n1's opt-in diagnostics are run by the preflight, as a dry run runs
// none of their code: with M2E_SPA_DIAG or M2E_SPA_WAL_WARM and kvm-n1
// planned, walcore (the workers' linux/amd64 build, checked for its kind,
// and this machine's, run on a real file just written), IO_SAMPLER for 2 s
// on a fake tree with that file as its WAL, WAL_LOOK on it, io_brief,
// io_phase_brief and phase_order_brief on canned MARK and stage lines,
// warm-wal.sh written and parsed, spa-pod.sh parsed and spa-bench.py
// compiled and asked for its cycles phase. Off, or without kvm-n1, it is
// not tried. A kit file that does not work, or a walcore that is not the
// workers' kind or counts a file just written as not cached, refuses the
// run.
func TestM2EKSPreflightRunsTheKVMDiagnostics(t *testing.T) {
	needTools(t, "python3", "jq", "perl", "awk")
	ok := regexp.MustCompile(`SAY preflight: kvm-n1's diagnostics \(M2E_SPA_DIAG, M2E_SPA_WAL_WARM\): ok \(walcore ran here on a real file \([1-9][0-9]* of 65536 bytes cached; ` +
		`the workers' copy is linux/amd64\); the samplers, briefs and bench scripts ran\)`)
	const failed = "SAY preflight: kvm-n1's diagnostics (M2E_SPA_DIAG, M2E_SPA_WAL_WARM): FAILED"
	vars := "workers=aerolvm-workers\n" + diagKit(t)
	fns := append(append([]string{}, m2ePreflightFns...), "pf_kvm_diag", "io_phase_table", "phase_labels", "io_brief", "io_phase_brief", "phase_order_brief", "warm_wal_script")
	// Prebuilt folders with one walcore swapped: the workers' copy built
	// for linux/arm64 (a 64-bit ELF program, only not x86: the check reads
	// the machine field), the workers' copy a script, and a walcore that
	// counts nothing cached.
	swapped := func(name, with string) string {
		dir := t.TempDir()
		for _, f := range []string{"aerolvm", "envbox-seal", "aerolvm-netprobe", "walcore", "walcore-host"} {
			src := filepath.Join(m2ePrebuilt(t), f)
			if f == name {
				src = with
			}
			mustWrite(t, filepath.Join(dir, f), string(mustRead(t, src)))
			if err := os.Chmod(filepath.Join(dir, f), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	blind := filepath.Join(t.TempDir(), "walcore")
	mustWrite(t, blind, "#!/bin/sh\nfor f; do s=0; [ -f \"$f\" ] && s=$(wc -c < \"$f\" | tr -d ' '); echo \"$f res=0 size=$s\"; done\n")
	// A walcore that counts the file as 0 the first time it is asked, as one
	// did on a busy Mac, then counts for real: the preflight asks again.
	asked := filepath.Join(t.TempDir(), "asked")
	once := filepath.Join(t.TempDir(), "walcore")
	mustWrite(t, once, "#!/bin/sh\nif [ ! -f "+shellQuote(asked)+" ]; then : > "+shellQuote(asked)+"; echo \"$1 res=0 size=65536\"; exit 0; fi\nexec "+
		shellQuote(filepath.Join(m2ePrebuilt(t), "walcore-host"))+" \"$@\"\n")
	broken := t.TempDir()
	for _, f := range []string{"m2/spa-pod.sh", "m2/spa-bench.py", "m4/n1-stats.py"} {
		b, err := os.ReadFile(k8sFile(t, strings.Split(f, "/")...))
		if err != nil {
			t.Fatal(err)
		}
		if f == "m2/spa-bench.py" {
			b = append(b, []byte("\ndef broken(:\n")...)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(broken, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(broken, f), string(b))
	}
	for _, tc := range []struct {
		name, env, steps, k8s, prebuilt string
		want                            string // "" for not tried, "ok" for the ok line
		code                            int
		why                             string // for a failure, what it must say
	}{
		{"diag", "export M2E_SPA_DIAG=1\n", "kvm-n1", "", "", "ok", 0, ""},
		{"WAL warm", "export M2E_SPA_WAL_WARM=1\n", "kvm-n1", "", "", "ok", 0, ""},
		{"off", "", "kvm-n1", "", "", "", 0, ""},
		{"no kvm-n1", "export M2E_SPA_DIAG=1\n", "kvm-verify", "", "", "", 0, ""},
		{"a broken spa-bench.py", "export M2E_SPA_DIAG=1\n", "kvm-n1", broken, "", failed, 2, "spa-bench.py does not compile"},
		{"the workers' walcore is for arm64", "export M2E_SPA_DIAG=1\n", "kvm-n1", "", swapped("walcore", filepath.Join(m2ePrebuilt(t), "walcore-linux-arm64")),
			failed, 2, "/walcore is not a 64-bit x86 ELF program (the workers' kind): 7f454c4602"},
		{"the workers' walcore is a script", "export M2E_SPA_DIAG=1\n", "kvm-n1", "", swapped("walcore", blind), failed, 2,
			"/walcore is not a 64-bit x86 ELF program (the workers' kind): 23212f62696e"},
		{"a walcore that counts 0 once, then right", "export M2E_SPA_DIAG=1\n", "kvm-n1", "", swapped("walcore-host", once), "ok", 0, ""},
		{"a walcore that counts nothing cached", "export M2E_SPA_DIAG=1\n", "kvm-n1", "", swapped("walcore-host", blind), failed, 2,
			"walcore read a 64 KiB file just written and read, three times, as: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			prebuilt := tc.prebuilt
			if prebuilt == "" {
				prebuilt = m2ePrebuilt(t)
			}
			pre := m2ePreflightPre(t, sd, "1", tc.steps, "kvm") + "KIT_PY=" + shellQuote(m2eStubPython(t)) + "\nM2E_PREBUILT=" + shellQuote(prebuilt) + "\n" + vars + tc.env
			if tc.k8s != "" {
				pre += "K8S=" + shellQuote(tc.k8s) + "\n"
			}
			out, code := m2eFuncs(t, pre, fns, "local_preflight")
			if code != tc.code {
				t.Fatalf("exit %d, want %d:\n%s", code, tc.code, out)
			}
			if tc.want == "" {
				if strings.Contains(out, "kvm-n1's diagnostics") {
					t.Errorf("the diagnostics were tried:\n%s", out)
				}
				return
			}
			if tc.want == "ok" {
				if !ok.MatchString(out) {
					t.Errorf("no ok line in:\n%s", out)
				}
			} else if !strings.Contains(out, tc.want) {
				t.Errorf("no %q in:\n%s", tc.want, out)
			}
			if !strings.Contains(out, tc.why) {
				t.Errorf("no %q in:\n%s", tc.why, out)
			}
			if tc.code == 2 && strings.Contains(out, "n1-stats.py: FAILED") {
				t.Errorf("the broken kit failed n1-stats.py too, not only the diagnostics:\n%s", out)
			}
		})
	}
}

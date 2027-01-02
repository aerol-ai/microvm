package safety

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The BYOC lab's cli-signin step (#2819) offline. Stand-ins for go (whose
// build writes a fake aerolvm), curl, and the lab's own reach and
// dex_login let the step's own lines run with no cluster: the Dex sign-in
// reaches `aerolvm login` on stdin only, the caller's token variables
// never reach the CLI, the API token `aerolvm token create` prints goes to
// the sandbox calls in a header file only, and both files are gone at the
// end. The live step needs the lab's two kind clusters.

// labCliSigninStubs writes the stand-ins into a folder and returns it.
func labCliSigninStubs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		// The CLI go build writes: it logs what it was given and answers
		// as aerolvm does.
		"fake-aerolvm": `echo "cli $* | SB_PAT_TOKEN=${SB_PAT_TOKEN:-} SB_API_TOKEN=${SB_API_TOKEN:-} SB_API_URL=${SB_API_URL:-} XDG=${XDG_CONFIG_HOME:-}" >> "$STUB_LOG"
case "$1" in
  login)
    echo "cli-stdin $(cat)" >> "$STUB_LOG"
    [ -z "${CLI_LOGIN_FAIL:-}" ] || { echo "aerolvm: 401 unauthorized" >&2; exit 1; }
    echo "aerolvm: logged in" >&2 ;;
  token) echo "${CLI_TOKEN:-avm_fake}" ;;
esac
exit 0`,
		"go": `echo "go $*" >> "$STUB_LOG"
[ -z "${GO_FAIL:-}" ] || { echo "build failed" >&2; exit 1; }
out=""
while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
cp "$FAKE_CLI" "$out" && chmod +x "$out"`,
		"curl": `method=GET url="" hdr=""
while [ $# -gt 0 ]; do
  case "$1" in
    -H) case "$2" in @*) hdr="$(cat "${2#@}")" ;; esac; shift ;;
    -X) method="$2"; shift ;;
    http*) url="$1" ;;
  esac
  shift
done
echo "curl $method $url | $hdr" >> "$STUB_LOG"
case "$method $url" in
  "POST "*/v1/sandboxes) echo '{"id":"sb-1"}' ;;
  "POST "*/execute) printf '{"result":"byoc-42\\n"}\n' ;;
esac
exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestByocLabCliSignin(t *testing.T) {
	needTools(t, "python3", "sed", "od", "tr", "tail", "grep")
	stubs := labCliSigninStubs(t)
	for _, tc := range []struct {
		name  string
		env   []string
		want  []string // lines the report must hold, in order
		calls []string // lines the call log must hold
		never []string // what the call log must not hold
	}{
		{
			name: "signs in, makes a token, and a sandbox runs a command",
			want: []string{
				"PASS cli-signin: aerolvm login at a B gateway takes B's identity provider's sign-in",
				"PASS cli-signin: aerolvm token create makes an API token at the B gateway",
				"PASS cli-signin: that token makes a sandbox through a B gateway",
				"PASS cli-signin: the sandbox runs a command with that token",
			},
			calls: []string{
				"cli login http://127.0.0.1:4242 --name byoc-b --token-stdin | SB_PAT_TOKEN= SB_API_TOKEN= SB_API_URL= XDG=",
				"cli-stdin id-token-from-dex",
				"cli token create --name byoc-lab-cli-",
				"--role runner --team byoc --expires-in 1h",
				"curl POST http://127.0.0.1:4242/v1/sandboxes | Authorization: Bearer avm_fake",
				"curl POST http://127.0.0.1:4242/v1/sandboxes/sb-1/toolbox/process/execute | Authorization: Bearer avm_fake",
				"curl DELETE http://127.0.0.1:4242/v1/sandboxes/sb-1 | Authorization: Bearer avm_fake",
			},
			never: []string{"caller-pat", "caller-url", "cli login http://127.0.0.1:4242 id-token-from-dex"},
		},
		{
			name:  "no go: the build step fails, nothing else runs",
			env:   []string{"GO_FAIL=1"},
			want:  []string{"FAIL cli-signin: build the aerolvm CLI | build failed"},
			never: []string{"cli login", "curl"},
		},
		{
			name:  "the gateway refuses the sign-in: it stops there",
			env:   []string{"CLI_LOGIN_FAIL=1"},
			want:  []string{"FAIL cli-signin: aerolvm login at a B gateway takes B's identity provider's sign-in | aerolvm: 401 unauthorized"},
			never: []string{"cli token create", "curl"},
		},
		{
			name:  "token create prints no API token: it stops there",
			env:   []string{"CLI_TOKEN=not-a-token"},
			want:  []string{"FAIL cli-signin: aerolvm token create makes an API token at the B gateway"},
			never: []string{"curl"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, log := byocLabEnv(t, append([]string{"FAKE_CLI=" + filepath.Join(stubs, "fake-aerolvm"),
				"SB_PAT_TOKEN=caller-pat", "SB_API_TOKEN=caller-pat", "SB_API_URL=caller-url", "DEX_TOKEN=id-token-from-dex"}, tc.env...)...)
			env = prependPath(env, stubs)
			sd := t.TempDir()
			out, code := byocLab(t, env, sd, `reach() { echo 4242; }
dex_login() { printf 'Authorization: Bearer %s\n' "$DEX_TOKEN" >"$sd/auth-dex"; }
check_cli_signin
echo "failed=$failed"`)
			if code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			report, _ := os.ReadFile(filepath.Join(sd, "lab.txt"))
			calls, _ := os.ReadFile(log)
			rest := string(report)
			for _, w := range tc.want {
				i := strings.Index(rest, w)
				if i < 0 {
					t.Fatalf("the report lacks %q (in order):\n%s", w, report)
				}
				rest = rest[i+len(w):]
			}
			for _, w := range tc.calls {
				if !strings.Contains(string(calls), w) {
					t.Errorf("the calls lack %q:\n%s", w, calls)
				}
			}
			for _, n := range tc.never {
				if strings.Contains(string(calls), n) {
					t.Errorf("the calls hold %q:\n%s", n, calls)
				}
			}
			// The sign-in and the API token never stay behind.
			for _, f := range []string{"auth-dex", "cli-token"} {
				if _, err := os.Stat(filepath.Join(sd, f)); err == nil {
					t.Errorf("%s is still in the state folder", f)
				}
			}
			if !strings.Contains(out, "failed=1") && strings.Contains(string(report), "FAIL") {
				t.Errorf("a FAIL did not set failed:\n%s", out)
			}
		})
	}
}

// prependPath puts dir first on env's PATH.
func prependPath(env []string, dir string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			e = "PATH=" + dir + string(os.PathListSeparator) + p
		}
		out = append(out, e)
	}
	return out
}

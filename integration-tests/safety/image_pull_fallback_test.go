package safety

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ECR Public refuses an anonymous pull from an address past its data
// limit, and GitHub's runners share addresses: the kubernetes job failed
// on "Data limit exceeded" twice (run 51862972041). scripts/pull-image.sh
// tries ECR Public twice, then the same tag and digest from mirror.gcr.io,
// never Docker Hub, and checks a golang image's Go. These checks run it
// against a fake docker, and keep the job's ECR Public pulls going
// through it.

// fakeDocker is a docker for pull-image.sh. A pull of public.ecr.aws fails
// FAKE_ECR_FAILS times first, one of mirror.gcr.io fails with
// FAKE_MIRROR_DOWN, and any other pull fails with "no test allows". An
// image is in Docker once pulled, or when the test lists it in have.
// Inspect gives FAKE_DIGEST, after another repository's digest (an image
// pulled under two names lists both) and FAKE_EXTRA_DIGEST of the same
// repository when set. Run prints FAKE_GOVERSION, or fails with
// FAKE_RUN_FAILS.
const fakeDocker = `#!/bin/sh
s="$FAKE_STATE"
printf '%s\n' "$*" >> "$s/calls"
case "$1" in
pull)
  ref="$3"
  case "$ref" in
  public.ecr.aws/*)
    n=$(( $(cat "$s/ecr-tries" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$s/ecr-tries"
    if [ "$n" -le "${FAKE_ECR_FAILS:-0}" ]; then
      echo "Error response from daemon: error from registry: Data limit exceeded" >&2
      exit 1
    fi ;;
  mirror.gcr.io/*)
    if [ -n "${FAKE_MIRROR_DOWN:-}" ]; then
      echo "Error response from daemon: mirror down" >&2
      exit 1
    fi ;;
  *)
    echo "fake docker: pulled $ref, which no test allows" >&2
    exit 3 ;;
  esac
  echo "$ref" >> "$s/have"
  exit 0 ;;
image)
  for a; do ref="$a"; done
  grep -qxF "$ref" "$s/have" 2>/dev/null || exit 1
  case "$*" in *RepoDigests*)
    repo="${ref%@*}"
    case "${repo##*/}" in *:*) repo="${repo%:*}" ;; esac
    echo "registry.example/other@sha256:$(printf '%064d' 0)"
    [ -n "${FAKE_EXTRA_DIGEST:-}" ] && echo "$repo@$FAKE_EXTRA_DIGEST"
    echo "$repo@$FAKE_DIGEST" ;;
  esac
  exit 0 ;;
run)
  [ -n "${FAKE_RUN_FAILS:-}" ] && exit 125
  echo "$FAKE_GOVERSION"
  exit 0 ;;
esac
exit 4
`

type pullRun struct {
	out, errOut string
	code        int
	calls       []string
}

// pulls is every docker pull the run made, by image.
func (r pullRun) pulls() []string {
	var p []string
	for _, c := range r.calls {
		if f := strings.Fields(c); len(f) == 3 && f[0] == "pull" && f[1] == "-q" {
			p = append(p, f[2])
		}
	}
	return p
}

func runPullImage(t *testing.T, ref string, have []string, env ...string) pullRun {
	t.Helper()
	needTools(t)
	bin, state := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(fakeDocker), 0o755); err != nil {
		t.Fatal(err)
	}
	if len(have) > 0 {
		if err := os.WriteFile(filepath.Join(state, "have"), []byte(strings.Join(have, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "pull-image.sh"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", script, ref)
	cmd.Dir = t.TempDir()
	cmd.Env = append(m4Environ(), append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + t.TempDir(), "FAKE_STATE=" + state, "AEROL_PULL_RETRY_WAIT=0",
		"FAKE_DIGEST=sha256:" + strings.Repeat("ab", 32), "FAKE_GOVERSION=go1.26.12",
	}, env...)...)
	cmd.WaitDelay = 5 * time.Second
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("pull-image.sh: %v", err)
	}
	var calls []string
	if log := readLog(t, filepath.Join(state, "calls")); log != "" {
		calls = strings.Split(strings.TrimSuffix(log, "\n"), "\n")
	}
	return pullRun{out: out.String(), errOut: errOut.String(), code: code, calls: calls}
}

func TestPullImageFallsBackToTheMirror(t *testing.T) {
	const (
		ecrGo    = "public.ecr.aws/docker/library/golang:1.26.12"
		mirrorGo = "mirror.gcr.io/library/golang:1.26.12"
	)
	ab := "@sha256:" + strings.Repeat("ab", 32)
	cd := "@sha256:" + strings.Repeat("cd", 32)
	for _, tc := range []struct {
		name      string
		ref       string
		have      []string
		env       []string
		wantCode  int
		wantOut   string
		wantPulls []string
		wantErr   string // in stderr
	}{
		{name: "ECR Public answers", ref: ecrGo, wantOut: ecrGo + ab, wantPulls: []string{ecrGo}, wantErr: "using public.ecr.aws"},
		{name: "ECR Public answers the second try", ref: ecrGo, env: []string{"FAKE_ECR_FAILS=1"},
			wantOut: ecrGo + ab, wantPulls: []string{ecrGo, ecrGo}, wantErr: "using public.ecr.aws"},
		{name: "ECR Public refuses twice: the mirror, same tag", ref: ecrGo, env: []string{"FAKE_ECR_FAILS=2"},
			wantOut: mirrorGo + ab, wantPulls: []string{ecrGo, ecrGo, mirrorGo}, wantErr: "using mirror.gcr.io"},
		{name: "the mirror holds another Go", ref: ecrGo, env: []string{"FAKE_ECR_FAILS=2", "FAKE_GOVERSION=go1.26.11"},
			wantCode: 1, wantPulls: []string{ecrGo, ecrGo, mirrorGo}, wantErr: "holds go1.26.11, not the Go 1.26.12"},
		{name: "ECR Public's own image is checked too", ref: ecrGo, env: []string{"FAKE_GOVERSION=go1.27.0"},
			wantCode: 1, wantPulls: []string{ecrGo}, wantErr: "holds go1.27.0"},
		{name: "a minor tag takes its patches", ref: "public.ecr.aws/docker/library/golang:1.26",
			wantOut: "public.ecr.aws/docker/library/golang:1.26" + ab, wantPulls: []string{"public.ecr.aws/docker/library/golang:1.26"}},
		{name: "a minor tag refuses another minor", ref: "public.ecr.aws/docker/library/golang:1.26", env: []string{"FAKE_GOVERSION=go1.260.1"},
			wantCode: 1, wantPulls: []string{"public.ecr.aws/docker/library/golang:1.26"}, wantErr: "holds go1.260.1"},
		{name: "the mirror fails too", ref: ecrGo, env: []string{"FAKE_ECR_FAILS=2", "FAKE_MIRROR_DOWN=1"},
			wantCode: 1, wantPulls: []string{ecrGo, ecrGo, mirrorGo}, wantErr: "failed too"},
		{name: "a digest stays the same on the mirror", ref: "public.ecr.aws/docker/library/alpine:3.20" + cd,
			env:     []string{"FAKE_ECR_FAILS=2", "FAKE_DIGEST=sha256:" + strings.Repeat("cd", 32)},
			wantOut: "mirror.gcr.io/library/alpine:3.20" + cd,
			wantPulls: []string{"public.ecr.aws/docker/library/alpine:3.20" + cd, "public.ecr.aws/docker/library/alpine:3.20" + cd,
				"mirror.gcr.io/library/alpine:3.20" + cd}},
		{name: "a digest that is not the repository's first", ref: "public.ecr.aws/docker/library/alpine:3.20" + cd,
			env:     []string{"FAKE_EXTRA_DIGEST=sha256:" + strings.Repeat("ab", 32), "FAKE_DIGEST=sha256:" + strings.Repeat("cd", 32)},
			wantOut: "public.ecr.aws/docker/library/alpine:3.20" + cd, wantPulls: []string{"public.ecr.aws/docker/library/alpine:3.20" + cd}},
		{name: "go does not run", ref: ecrGo, env: []string{"FAKE_RUN_FAILS=1"},
			wantCode: 1, wantPulls: []string{ecrGo}, wantErr: "could not run go"},
		{name: "a digest the registry does not hold", ref: "public.ecr.aws/docker/library/alpine:3.20" + cd,
			wantCode: 1, wantPulls: []string{"public.ecr.aws/docker/library/alpine:3.20" + cd}, wantErr: "came with digest"},
		{name: "an image Docker has is not pulled", ref: ecrGo, have: []string{ecrGo}, wantOut: ecrGo + ab, wantErr: "already in Docker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runPullImage(t, tc.ref, tc.have, tc.env...)
			if r.code != tc.wantCode {
				t.Fatalf("exit %d, want %d\nstdout %q\nstderr %s", r.code, tc.wantCode, r.out, r.errOut)
			}
			if got := strings.TrimSuffix(r.out, "\n"); got != tc.wantOut {
				t.Errorf("stdout %q, want %q", got, tc.wantOut)
			}
			if got := r.pulls(); strings.Join(got, " ") != strings.Join(tc.wantPulls, " ") {
				t.Errorf("pulled %q, want %q", got, tc.wantPulls)
			}
			if !strings.Contains(r.errOut, tc.wantErr) {
				t.Errorf("stderr does not say %q:\n%s", tc.wantErr, r.errOut)
			}
			// Docker Hub is never asked, under any name.
			if strings.Contains(r.errOut, "no test allows") {
				t.Errorf("pulled from a registry other than ECR Public and its mirror:\n%s", r.errOut)
			}
		})
	}
}

// Only ECR Public's copies of Docker's official images have a mirror with
// the same names; anything else is refused before docker runs.
func TestPullImageRefusesOtherImages(t *testing.T) {
	for _, ref := range []string{
		"", "golang:1.26.12", "docker.io/library/golang:1.26.12", "library/golang:1.26.12",
		"mirror.gcr.io/library/golang:1.26.12", "public.ecr.aws/karpenter/karpenter:1.15.1",
		"public.ecr.aws/docker/library/", "public.ecr.aws/docker/library/golang:1.26.12 --help",
	} {
		r := runPullImage(t, ref, nil)
		if r.code != 2 || len(r.calls) != 0 || r.out != "" {
			t.Errorf("%q: exit %d, docker calls %q, stdout %q; want exit 2, no call, nothing printed", ref, r.code, r.calls, r.out)
		}
	}
}

// The kubernetes job's ECR Public pulls go through the fallback: the
// golang image, pod mode's sandbox image, and split.sh's sandbox and
// client images.
func TestKubernetesJobPullsECRPublicThroughTheFallback(t *testing.T) {
	var golang kindStep
	for _, s := range readTestWorkflow(t).Jobs["kubernetes"].Steps {
		if s.ID == "golang" {
			golang = s
		}
	}
	if !strings.Contains(golang.Run, `scripts/pull-image.sh "$image"`) || strings.Contains(golang.Run, "docker pull") {
		t.Errorf("the golang step does not pull through scripts/pull-image.sh:\n%s", golang.Run)
	}
	if !strings.Contains(readRepoFile(t, ".github", "workflows", "test.yml"), "\n              - 'scripts/pull-image.sh'\n") {
		t.Error("test.yml's kubernetes filter does not list scripts/pull-image.sh, so a change to it would not run the job")
	}
	if !strings.Contains(readRepoFile(t, "integration-tests", "k8s", "podmode.sh"), `"$ROOT/scripts/pull-image.sh" "$sandbox_image"`) {
		t.Error("podmode.sh does not pull its sandbox image through scripts/pull-image.sh")
	}
	// Every ECR Public name in split.sh is one it pulls through the
	// fallback; the steps use what that pull picked.
	sc := bufio.NewScanner(strings.NewReader(readRepoFile(t, "integration-tests", "k8s", "split.sh")))
	for n := 1; sc.Scan(); n++ {
		if l := sc.Text(); strings.Contains(l, "public.ecr.aws/") && !strings.HasPrefix(strings.TrimSpace(l), "#") &&
			!strings.Contains(l, `"$ROOT/scripts/pull-image.sh" public.ecr.aws/docker/library/`) {
			t.Errorf("split.sh:%d names ECR Public outside scripts/pull-image.sh: %s", n, l)
		}
	}
	// The fallback is Google's mirror, under the same names.
	script := readRepoFile(t, "scripts", "pull-image.sh")
	for _, want := range []string{"ecr=public.ecr.aws/docker/library/", "mirror=mirror.gcr.io/library/", `"$mirror${ref#"$ecr"}"`} {
		if !strings.Contains(script, want) {
			t.Errorf("scripts/pull-image.sh does not contain %q", want)
		}
	}
	if strings.Contains(script, "docker.io") {
		t.Error("scripts/pull-image.sh names docker.io: it must never pull Docker Hub")
	}
}

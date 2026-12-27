package safety

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The kubernetes job's pod-mode steps once let the kind node pull a
// sandbox image whenever kind load docker-image failed, and on GitHub's
// runners it always failed: Docker's containerd image store keeps one
// platform of a pulled image, and kind imports all of them. The node's
// pull then got ECR Public's "429 Too Many Requests: Data limit exceeded"
// (#2392's run 52073728147), and every sandbox step failed on
// ErrImagePull. scripts/kind-load-image.sh loads the node's platform from
// an archive and stops with a clear error when it cannot. These checks
// run it against a fake docker and a fake kind, and keep the pod-mode
// scripts going through it.

// fakeKindDocker is a docker for kind-load-image.sh. Info prints
// FAKE_ARCH. An image is in Docker once pulled, or when the test lists it
// in have. A pull fails FAKE_PULL_FAILS times first. Save's help names
// --platform unless FAKE_OLD_DOCKER is set; save writes the archive, or
// fails with FAKE_SAVE_FAILS. Exec runs crictl inspecti in a node: it
// fails for the node named in FAKE_NODE_LACKS.
const fakeKindDocker = `#!/bin/sh
s="$FAKE_STATE"
printf 'docker %s\n' "$*" >> "$s/calls"
case "$1" in
info) echo "$FAKE_ARCH"; exit 0 ;;
image)
  grep -qxF "$3" "$s/have" 2>/dev/null || { echo "Error: No such image: $3" >&2; exit 1; }
  exit 0 ;;
pull)
  for a; do ref="$a"; done
  n=$(( $(cat "$s/pull-tries" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$s/pull-tries"
  if [ "$n" -le "${FAKE_PULL_FAILS:-0}" ]; then
    echo "Error response from daemon: toomanyrequests: Data limit exceeded (try $n)" >&2
    exit 1
  fi
  echo "$ref" >> "$s/have"
  exit 0 ;;
save)
  if [ "$2" = --help ]; then
    echo "Usage:  docker save [OPTIONS] IMAGE [IMAGE...]"
    echo "  -o, --output string     Write to a file, instead of STDOUT"
    [ -n "${FAKE_OLD_DOCKER:-}" ] || echo "      --platform string   Save only the given platform"
    exit 0
  fi
  if [ -n "${FAKE_SAVE_FAILS:-}" ]; then
    echo "Error response from daemon: $FAKE_SAVE_FAILS" >&2
    exit 1
  fi
  while [ $# -gt 0 ]; do
    [ "$1" = -o ] && out="$2"
    shift
  done
  echo archive > "$out"
  echo "$out" > "$s/archive"
  exit 0 ;;
exec)
  [ "$2" = "${FAKE_NODE_LACKS:-}" ] && { echo "no such image" >&2; exit 1; }
  exit 0 ;;
esac
exit 4
`

// fakeKind lists FAKE_NODES for the cluster named FAKE_CLUSTER, and loads
// an archive that exists, unless FAKE_KIND_LOAD_FAILS says why not.
const fakeKind = `#!/bin/sh
s="$FAKE_STATE"
printf 'kind %s\n' "$*" >> "$s/calls"
case "$1 $2" in
"get nodes")
  [ "$4" = "$FAKE_CLUSTER" ] || { echo "No kind nodes found for cluster \"$4\"." >&2; exit 0; }
  for n in $FAKE_NODES; do echo "$n"; done
  exit 0 ;;
"load image-archive")
  [ -s "$5" ] || { echo "ERROR: no archive at $5" >&2; exit 1; }
  if [ -n "${FAKE_KIND_LOAD_FAILS:-}" ]; then
    echo "ERROR: failed to load image: command \"docker exec --privileged -i kind-control-plane ctr ... import\" failed with error: exit status 1" >&2
    echo "Command Output: ctr: $FAKE_KIND_LOAD_FAILS" >&2
    exit 1
  fi
  exit 0 ;;
esac
exit 4
`

// fakeSleep records how long the script waited.
const fakeSleep = `#!/bin/sh
echo "$1" >> "$FAKE_STATE/sleeps"
`

type kindLoadRun struct {
	errOut  string
	code    int
	calls   []string
	sleeps  []string
	archive string
}

func runKindLoadImage(t *testing.T, args []string, have []string, env ...string) kindLoadRun {
	t.Helper()
	needTools(t)
	bin, state := t.TempDir(), t.TempDir()
	for name, body := range map[string]string{"docker": fakeKindDocker, "kind": fakeKind, "sleep": fakeSleep} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if len(have) > 0 {
		if err := os.WriteFile(filepath.Join(state, "have"), []byte(strings.Join(have, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "kind-load-image.sh"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{script}, args...)...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(m4Environ(), append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir(), "FAKE_STATE=" + state,
		"FAKE_ARCH=x86_64", "FAKE_CLUSTER=podmode", "FAKE_NODES=podmode-control-plane podmode-worker",
	}, env...)...)
	cmd.WaitDelay = 5 * time.Second
	var errOut strings.Builder
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("kind-load-image.sh: %v", err)
	}
	if len(out) != 0 {
		t.Errorf("kind-load-image.sh printed %q on stdout; its messages go to stderr", out)
	}
	lines := func(name string) []string {
		if log := readLog(t, filepath.Join(state, name)); log != "" {
			return strings.Split(strings.TrimSuffix(log, "\n"), "\n")
		}
		return nil
	}
	r := kindLoadRun{errOut: errOut.String(), code: code, calls: lines("calls"), sleeps: lines("sleeps")}
	if a := lines("archive"); len(a) > 0 {
		r.archive = a[0]
	}
	return r
}

// matching is every call that starts with prefix.
func (r kindLoadRun) matching(prefix string) []string {
	var m []string
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			m = append(m, c)
		}
	}
	return m
}

func TestKindLoadImageLoadsTheNodesPlatformOrStops(t *testing.T) {
	const (
		busybox = "public.ecr.aws/docker/library/busybox:1.36.1"
		curl    = "mirror.gcr.io/curlimages/curl:8.11.1"
	)
	verify := []string{
		"docker exec podmode-control-plane crictl inspecti -q " + busybox,
		"docker exec podmode-worker crictl inspecti -q " + busybox,
	}
	for _, tc := range []struct {
		name       string
		image      string
		have       bool
		env        []string
		wantCode   int
		wantPulls  int
		wantSave   string // the docker save call, without its -o argument
		wantLoad   bool   // kind load image-archive ran
		wantVerify []string
		wantSleeps []string
		wantErr    []string // each in stderr
	}{
		{name: "an image Docker holds: its amd64 archive, checked in each node", image: busybox, have: true,
			wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: verify,
			wantErr: []string{"loaded " + busybox + " (linux/amd64) into podmode"}},
		{name: "an arm64 Docker saves arm64", image: busybox, have: true, env: []string{"FAKE_ARCH=aarch64"},
			wantSave: "docker save --platform linux/arm64 " + busybox, wantLoad: true, wantVerify: verify},
		{name: "AEROL_KIND_PLATFORM wins", image: busybox, have: true, env: []string{"AEROL_KIND_PLATFORM=linux/arm64/v8"},
			wantSave: "docker save --platform linux/arm64/v8 " + busybox, wantLoad: true, wantVerify: verify},
		{name: "an image Docker lacks is pulled for the node's platform", image: curl, wantPulls: 1,
			wantSave: "docker save --platform linux/amd64 " + curl, wantLoad: true,
			wantVerify: []string{"docker exec podmode-control-plane crictl inspecti -q " + curl, "docker exec podmode-worker crictl inspecti -q " + curl}},
		{name: "a pull refused twice: waits 5 s, then 15 s, and the third pull loads", image: busybox, env: []string{"FAKE_PULL_FAILS=2"},
			wantPulls: 3, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: verify,
			wantSleeps: []string{"5", "15"},
			wantErr: []string{"docker pull " + busybox + " failed (try 1 of 3), again in 5s: Error response from daemon: toomanyrequests: Data limit exceeded (try 1)",
				"failed (try 2 of 3), again in 15s"}},
		{name: "AEROL_KIND_PULL_WAIT sets the waits", image: busybox, env: []string{"FAKE_PULL_FAILS=2", "AEROL_KIND_PULL_WAIT=2"},
			wantPulls: 3, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: verify,
			wantSleeps: []string{"2", "6"}},
		{name: "a pull refused three times stops, and says the node would pull it", image: busybox, env: []string{"FAKE_PULL_FAILS=3"},
			wantCode: 1, wantPulls: 3, wantSleeps: []string{"5", "15"},
			wantErr: []string{"could not load " + busybox + " into kind cluster podmode: docker pull --platform linux/amd64 failed 3 times; the last said: Error response from daemon: toomanyrequests: Data limit exceeded (try 3)",
				"the node would pull it from the internet instead, so this stops here"}},
		{name: "a Docker without save --platform saves the image whole", image: busybox, have: true, env: []string{"FAKE_OLD_DOCKER=1"},
			wantSave: "docker save " + busybox, wantLoad: true, wantVerify: verify},
		{name: "a failed save stops", image: busybox, have: true, env: []string{"FAKE_SAVE_FAILS=no match for platform in manifest"},
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox,
			wantErr: []string{"could not load " + busybox + " into kind cluster podmode: docker save --platform linux/amd64 failed: Error response from daemon: no match for platform in manifest"}},
		{name: "a failed kind load stops, with kind's own words", image: busybox, have: true, env: []string{"FAKE_KIND_LOAD_FAILS=content digest sha256:abc: not found"},
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true,
			wantErr: []string{"could not load " + busybox + " into kind cluster podmode: kind load image-archive failed:", "ctr: content digest sha256:abc: not found"}},
		{name: "a node that does not list the image stops", image: busybox, have: true, env: []string{"FAKE_NODE_LACKS=podmode-worker"},
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: verify,
			wantErr: []string{"node podmode-worker does not list it after the load (crictl inspecti)"}},
		{name: "a cluster kind does not know stops before docker", image: busybox, have: true, env: []string{"FAKE_CLUSTER=other"},
			wantCode: 1, wantErr: []string{"could not load " + busybox + " into kind cluster podmode: kind lists no nodes for it"}},
		{name: "an architecture kind has no node for stops", image: busybox, have: true, env: []string{"FAKE_ARCH=s390x"},
			wantCode: 1, wantErr: []string{"Docker's architecture is not amd64 or arm64"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var have []string
			if tc.have {
				have = []string{tc.image}
			}
			r := runKindLoadImage(t, []string{"podmode", tc.image}, have, tc.env...)
			if r.code != tc.wantCode {
				t.Fatalf("exit %d, want %d\nstderr %s\ncalls %q", r.code, tc.wantCode, r.errOut, r.calls)
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(r.errOut, want) {
					t.Errorf("stderr does not say %q:\n%s", want, r.errOut)
				}
			}
			pulls := r.matching("docker pull ")
			if len(pulls) != tc.wantPulls {
				t.Errorf("pulled %d times, want %d: %q", len(pulls), tc.wantPulls, pulls)
			}
			for _, p := range pulls {
				if want := "docker pull -q --platform "; !strings.HasPrefix(p, want) {
					t.Errorf("a pull for every platform (%q); want %q", p, want)
				}
			}
			var saves []string
			for _, s := range r.matching("docker save ") {
				if s != "docker save --help" {
					saves = append(saves, regexp.MustCompile(` -o \S+`).ReplaceAllString(s, ""))
				}
			}
			if got := strings.Join(saves, "|"); got != tc.wantSave {
				t.Errorf("saved %q, want %q", got, tc.wantSave)
			}
			loads := r.matching("kind load ")
			if tc.wantLoad && (len(loads) != 1 || loads[0] != "kind load image-archive --name podmode "+r.archive) {
				t.Errorf("kind loads %q, want one image-archive load of %q", loads, r.archive)
			}
			if !tc.wantLoad && len(loads) != 0 {
				t.Errorf("kind loads %q, want none", loads)
			}
			if got := r.matching("docker exec "); strings.Join(got, "|") != strings.Join(tc.wantVerify, "|") {
				t.Errorf("node checks %q, want %q", got, tc.wantVerify)
			}
			if strings.Join(r.sleeps, " ") != strings.Join(tc.wantSleeps, " ") {
				t.Errorf("waited %q, want %q", r.sleeps, tc.wantSleeps)
			}
			// The archive is the script's own, and gone when it ends.
			if r.archive != "" {
				if _, err := os.Stat(r.archive); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the archive %s outlived the script (%v)", r.archive, err)
				}
			}
		})
	}
}

func TestKindLoadImageRefusesBadArguments(t *testing.T) {
	for _, args := range [][]string{
		nil, {"podmode"}, {"", "mirror.gcr.io/curlimages/curl:8.11.1"}, {"podmode", ""},
		{"podmode", "mirror.gcr.io/curlimages/curl:8.11.1 --help"}, {"podmode", "a", "b"},
	} {
		r := runKindLoadImage(t, args, nil)
		if r.code != 2 || len(r.calls) != 0 || !strings.Contains(r.errOut, "usage: kind-load-image.sh <kind cluster> <image>") {
			t.Errorf("%q: exit %d, calls %q, stderr %q; want exit 2, no call, the usage", args, r.code, r.calls, r.errOut)
		}
	}
}

// The pod-mode scripts load every image a sandbox or probe pod runs
// through the script, and stop when it fails: none lets the node pull.
// kind load docker-image stays only for the aerolvm image they build
// (one platform, all of it in Docker).
func TestPodModeScriptsNeverLetTheNodePull(t *testing.T) {
	for script, loads := range map[string][]string{
		"podmode.sh":         {`"$ROOT/scripts/kind-load-image.sh" "$cluster" "$sandbox_image" || exit 1`, `"$ROOT/scripts/kind-load-image.sh" "$cluster" "$curl_image" || exit 1`},
		"podmode-warm.sh":    {`"$ROOT/scripts/kind-load-image.sh" "$cluster" "$image" || exit 1`},
		"podmode-cluster.sh": {`/../../scripts/kind-load-image.sh" "$cluster" "$image" || exit 1`},
	} {
		body := readRepoFile(t, "integration-tests", "k8s", script)
		for _, want := range loads {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not load an image with %s", script, want)
			}
		}
		for n, l := range strings.Split(body, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			if strings.Contains(l, "kind load docker-image") || regexp.MustCompile(`nodes? pulls?`).MatchString(l) {
				t.Errorf("%s:%d still loads with kind load docker-image or lets the node pull: %s", script, n+1, l)
			}
		}
	}
	for n, l := range strings.Split(readRepoFile(t, "integration-tests", "k8s", "podmode-image.sh"), "\n") {
		if strings.Contains(l, "kind load ") && !strings.Contains(l, `kind load docker-image --name "$cluster" "$registry/aerolvm:$tag" >/dev/null`) {
			t.Errorf("podmode-image.sh:%d loads something other than the aerolvm image it builds: %s", n+1, l)
		}
	}
	// The probe pod runs the sandbox image loaded above, and never pulls.
	if !regexp.MustCompile(`(?m)^      image: \$sandbox_image\n      imagePullPolicy: Never$`).MatchString(readRepoFile(t, "integration-tests", "k8s", "podmode.sh")) {
		t.Error("podmode.sh's probe pod does not run $sandbox_image with imagePullPolicy: Never")
	}
	if !strings.Contains(readRepoFile(t, ".github", "workflows", "test.yml"), "\n              - 'scripts/kind-load-image.sh'\n") {
		t.Error("test.yml's kubernetes filter does not list scripts/kind-load-image.sh, so a change to it would not run the job")
	}
}

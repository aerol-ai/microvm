package safety

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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
// FAKE_ARCH. Inspect gives a node's kind role: external-load-balancer for
// the node named in FAKE_LB, control-plane for any other, and fails for
// the one in FAKE_INSPECT_FAILS. An image is in Docker once pulled, or
// when the test lists it in have, with ID FAKE_ID. A pull fails
// FAKE_PULL_FAILS times first. Save's help names --platform unless
// FAKE_OLD_DOCKER is set; save writes the archive, or fails with
// FAKE_SAVE_FAILS. Exec runs crictl inspecti in a node, which fails for
// the node named in FAKE_NODE_LACKS. Asked for the image's ID, a node
// gives FAKE_PRELOADED, or nothing when unset or it is FAKE_NODE_STALE.
// Checked with -q, each node fails its first FAKE_LISTS_AFTER checks, as
// a CRI that has not yet handled containerd's ImageCreate event does.
const fakeKindDocker = `#!/bin/sh
s="$FAKE_STATE"
printf 'docker %s\n' "$*" >> "$s/calls"
case "$1" in
info) echo "$FAKE_ARCH"; exit 0 ;;
inspect)
  for a; do node="$a"; done
  [ "$node" = "${FAKE_INSPECT_FAILS:-}" ] && { echo "Error: No such object: $node" >&2; exit 1; }
  [ "$node" = "${FAKE_LB:-}" ] && { echo external-load-balancer; exit 0; }
  echo control-plane
  exit 0 ;;
image)
  for a; do ref="$a"; done
  grep -qxF "$ref" "$s/have" 2>/dev/null || { echo "Error: No such image: $ref" >&2; exit 1; }
  echo "$FAKE_ID"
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
  for a; do ref="$a"; done
  [ "$2" = "${FAKE_NODE_LACKS:-}" ] && { echo "level=fatal msg=\"no such image \\\"$ref\\\" present\"" >&2; exit 1; }
  case "$*" in *go-template*)
    if [ -z "${FAKE_PRELOADED:-}" ] || [ "$2" = "${FAKE_NODE_STALE:-}" ]; then echo "no such image" >&2; exit 1; fi
    echo "$FAKE_PRELOADED"
    exit 0 ;;
  esac
  n=$(( $(cat "$s/checks-$2" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$s/checks-$2"
  if [ "$n" -le "${FAKE_LISTS_AFTER:-0}" ]; then
    echo "level=fatal msg=\"no such image \\\"$ref\\\" present\" (check $n)" >&2
    exit 1
  fi
  echo '{"status": {"id": "'"$FAKE_ID"'"}}'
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
		"FAKE_ARCH=x86_64", "FAKE_CLUSTER=podmode", "FAKE_NODES=podmode-control-plane podmode-worker", "FAKE_ID=" + fakeImageID,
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

// fakeImageID is the ID fakeKindDocker gives every image it holds.
const fakeImageID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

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

// execNodes is the node of every docker exec whose command holds what.
func (r kindLoadRun) execNodes(what string) []string {
	var n []string
	for _, c := range r.matching("docker exec ") {
		if strings.Contains(c, what) {
			n = append(n, strings.Fields(c)[2])
		}
	}
	return n
}

func TestKindLoadImageLoadsTheNodesPlatformOrStops(t *testing.T) {
	const (
		busybox = "public.ecr.aws/docker/library/busybox:1.36.1"
		curl    = "mirror.gcr.io/curlimages/curl:8.11.1"
	)
	both := []string{"podmode-control-plane", "podmode-worker"}
	ha := []string{"FAKE_NODES=podmode-external-load-balancer podmode-control-plane podmode-control-plane2", "FAKE_LB=podmode-external-load-balancer"}
	haNodes := []string{"podmode-control-plane", "podmode-control-plane2"}
	for _, tc := range []struct {
		name       string
		image      string
		have       bool
		env        []string
		wantCode   int
		wantPulls  int
		wantAsked  []string // nodes asked for the image's ID before a load
		wantSave   string   // the docker save call, without its -o argument
		wantLoad   bool     // kind load image-archive ran
		wantVerify []string // nodes checked with crictl inspecti -q after it
		wantSleeps []string
		wantErr    []string // each in stderr
	}{
		{name: "an image Docker holds: its amd64 archive, checked in each node", image: busybox, have: true, wantAsked: both,
			wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both,
			wantErr: []string{"loaded " + busybox + " (linux/amd64) into podmode"}},
		{name: "an arm64 Docker saves arm64", image: busybox, have: true, env: []string{"FAKE_ARCH=aarch64"}, wantAsked: both,
			wantSave: "docker save --platform linux/arm64 " + busybox, wantLoad: true, wantVerify: both},
		// With AEROL_KIND_PLATFORM set no node is asked for the image's ID:
		// the ID cannot say which platform a node holds.
		{name: "AEROL_KIND_PLATFORM wins", image: busybox, have: true, env: []string{"AEROL_KIND_PLATFORM=linux/arm64/v8"},
			wantSave: "docker save --platform linux/arm64/v8 " + busybox, wantLoad: true, wantVerify: both},
		{name: "AEROL_KIND_PLATFORM set and every node holds Docker's ID: it loads", image: busybox, have: true,
			env:      []string{"AEROL_KIND_PLATFORM=linux/amd64", "FAKE_PRELOADED=" + fakeImageID},
			wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both},
		{name: "an image Docker lacks is pulled for the node's platform", image: curl, wantPulls: 1,
			wantSave: "docker save --platform linux/amd64 " + curl, wantLoad: true, wantVerify: both},
		{name: "a pull refused twice: waits 5 s, then 15 s, and the third pull loads", image: busybox, env: []string{"FAKE_PULL_FAILS=2"},
			wantPulls: 3, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both,
			wantSleeps: []string{"5", "15"},
			wantErr: []string{"docker pull " + busybox + " failed (try 1 of 3), again in 5s: Error response from daemon: toomanyrequests: Data limit exceeded (try 1)",
				"failed (try 2 of 3), again in 15s"}},
		{name: "AEROL_KIND_PULL_WAIT sets the waits", image: busybox, env: []string{"FAKE_PULL_FAILS=2", "AEROL_KIND_PULL_WAIT=2"},
			wantPulls: 3, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both,
			wantSleeps: []string{"2", "6"}},
		{name: "a pull refused three times stops, and says the node would pull it", image: busybox, env: []string{"FAKE_PULL_FAILS=3"},
			wantCode: 1, wantPulls: 3, wantSleeps: []string{"5", "15"},
			wantErr: []string{"could not load " + busybox + " into kind cluster podmode: docker pull --platform linux/amd64 failed 3 times; the last said: Error response from daemon: toomanyrequests: Data limit exceeded (try 3)",
				"the node would pull it from the internet instead, so this stops here"}},
		{name: "a Docker without save --platform saves the image whole", image: busybox, have: true, env: []string{"FAKE_OLD_DOCKER=1"}, wantAsked: both,
			wantSave: "docker save " + busybox, wantLoad: true, wantVerify: both},
		{name: "a failed save stops", image: busybox, have: true, env: []string{"FAKE_SAVE_FAILS=no match for platform in manifest"}, wantAsked: both,
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox,
			wantErr: []string{"could not load " + busybox + " into kind cluster podmode: docker save --platform linux/amd64 failed: Error response from daemon: no match for platform in manifest"}},
		{name: "a failed kind load stops, with kind's own words", image: busybox, have: true, env: []string{"FAKE_KIND_LOAD_FAILS=content digest sha256:abc: not found"}, wantAsked: both,
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true,
			wantErr: []string{"could not load " + busybox + " into kind cluster podmode: kind load image-archive failed:", "ctr: content digest sha256:abc: not found"}},
		// The CRI lists an image only once it has handled containerd's
		// ImageCreate event, which can come after kind load returns: the
		// kubernetes job failed on a check made at once (run 52174024174).
		{name: "a node whose CRI lists it 2s late: it waits, then goes on", image: curl, wantPulls: 1, env: []string{"FAKE_LISTS_AFTER=2"},
			wantSave: "docker save --platform linux/amd64 " + curl, wantLoad: true,
			wantVerify: append(slices.Repeat(both[:1], 3), slices.Repeat(both[1:], 3)...), wantSleeps: slices.Repeat([]string{"1"}, 4),
			wantErr: []string{"node podmode-control-plane listed " + curl + " 2s after the load", "node podmode-worker listed " + curl + " 2s after the load",
				"loaded " + curl + " (linux/amd64) into podmode"}},
		{name: "a node that never lists the image stops after 30s, with crictl's words", image: busybox, have: true, env: []string{"FAKE_NODE_LACKS=podmode-worker"}, wantAsked: both,
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true,
			wantVerify: append(both[:1:1], slices.Repeat(both[1:], 31)...), wantSleeps: slices.Repeat([]string{"1"}, 30),
			wantErr: []string{`node podmode-worker does not list it 30s after the load (crictl inspecti): level=fatal msg="no such image \"` + busybox + `\" present"`,
				"the node would pull it from the internet instead, so this stops here"}},
		{name: "AEROL_KIND_LIST_WAIT sets the wait", image: busybox, have: true, env: []string{"FAKE_NODE_LACKS=podmode-worker", "AEROL_KIND_LIST_WAIT=3"}, wantAsked: both,
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true,
			wantVerify: append(both[:1:1], slices.Repeat(both[1:], 4)...), wantSleeps: slices.Repeat([]string{"1"}, 3),
			wantErr: []string{"node podmode-worker does not list it 3s after the load (crictl inspecti)"}},
		{name: "AEROL_KIND_LIST_WAIT=0 checks once", image: busybox, have: true, env: []string{"FAKE_LISTS_AFTER=1", "AEROL_KIND_LIST_WAIT=0"}, wantAsked: both,
			wantCode: 1, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both[:1],
			wantErr: []string{"node podmode-control-plane does not list it 0s after the load (crictl inspecti): level=fatal", "(check 1)"}},
		{name: "a cluster kind does not know stops before docker", image: busybox, have: true, env: []string{"FAKE_CLUSTER=other"},
			wantCode: 1, wantErr: []string{"could not load " + busybox + " into kind cluster podmode: kind lists no nodes for it"}},
		{name: "an architecture kind has no node for stops", image: busybox, have: true, env: []string{"FAKE_ARCH=s390x"},
			wantCode: 1, wantErr: []string{"Docker's architecture is not amd64 or arm64"}},
		// An image every node holds, with the ID Docker gives it, is not
		// loaded again: lab.sh loads its probe image before every probe pod.
		{name: "every node holds it with Docker's ID: nothing loads", image: busybox, have: true, env: []string{"FAKE_PRELOADED=" + fakeImageID},
			wantAsked: both, wantErr: []string{busybox + " is already in every node of podmode (ID " + fakeImageID + ")"}},
		{name: "the nodes hold another ID under its name: it loads", image: busybox, have: true,
			env:       []string{"FAKE_PRELOADED=sha256:2222222222222222222222222222222222222222222222222222222222222222"},
			wantAsked: both, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both},
		{name: "one node lacks it: it loads, and every node is checked", image: busybox, have: true,
			env:       []string{"FAKE_PRELOADED=" + fakeImageID, "FAKE_NODE_STALE=podmode-worker"},
			wantAsked: both, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both},
		// The first node too: a node that holds it later must not hide one
		// that lacks it before.
		{name: "the first node lacks it: it loads", image: busybox, have: true,
			env:       []string{"FAKE_PRELOADED=" + fakeImageID, "FAKE_NODE_STALE=podmode-control-plane"},
			wantAsked: both, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: both},
		// kind get nodes lists an HA cluster's load balancer too, a haproxy
		// container with no crictl, which kind load skips.
		{name: "an HA cluster's load balancer is not a node", image: busybox, have: true, env: ha,
			wantAsked: haNodes, wantSave: "docker save --platform linux/amd64 " + busybox, wantLoad: true, wantVerify: haNodes},
		{name: "an HA cluster whose nodes hold it: nothing loads", image: busybox, have: true, env: append([]string{"FAKE_PRELOADED=" + fakeImageID}, ha...),
			wantAsked: haNodes, wantErr: []string{"is already in every node of podmode"}},
		{name: "only a load balancer stops", image: busybox, have: true,
			env:      []string{"FAKE_NODES=podmode-external-load-balancer", "FAKE_LB=podmode-external-load-balancer"},
			wantCode: 1, wantErr: []string{"into kind cluster podmode: kind lists only its load balancer, no node"}},
		{name: "a node whose role Docker cannot read stops", image: busybox, have: true, env: []string{"FAKE_INSPECT_FAILS=podmode-worker"},
			wantCode: 1, wantErr: []string{"into kind cluster podmode: docker inspect cannot read node podmode-worker's role: Error: No such object: podmode-worker"}},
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
			if got := r.execNodes(" crictl inspecti -o go-template --template {{.status.id}} " + tc.image); strings.Join(got, " ") != strings.Join(tc.wantAsked, " ") {
				t.Errorf("nodes asked for the image's ID %q, want %q", got, tc.wantAsked)
			}
			if got := r.execNodes(" crictl inspecti -q " + tc.image); strings.Join(got, " ") != strings.Join(tc.wantVerify, " ") {
				t.Errorf("nodes checked after the load %q, want %q", got, tc.wantVerify)
			}
			// Nothing else runs in a node, and nothing at all in the load
			// balancer.
			if got := r.execNodes(""); len(got) != len(tc.wantAsked)+len(tc.wantVerify) {
				t.Errorf("docker exec ran in %q: more than the ID asks and the checks", got)
			}
			if strings.Contains(strings.Join(r.execNodes(""), " "), "load-balancer") {
				t.Errorf("docker exec ran in the load balancer: %q", r.matching("docker exec "))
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
	// A wait bash cannot count to (08 reads as octal) or one that would
	// hold a run for hours.
	for _, wait := range []string{"x", "-1", "1.5", "08", "10000", "3 "} {
		r := runKindLoadImage(t, []string{"podmode", "mirror.gcr.io/curlimages/curl:8.11.1"}, nil, "AEROL_KIND_LIST_WAIT="+wait)
		if r.code != 2 || len(r.calls) != 0 || !strings.Contains(r.errOut, "AEROL_KIND_LIST_WAIT is a number of seconds, not "+wait) {
			t.Errorf("AEROL_KIND_LIST_WAIT=%q: exit %d, calls %q, stderr %q; want exit 2, no call, why", wait, r.code, r.calls, r.errOut)
		}
	}
}

// The pod-mode scripts load every image a sandbox or probe pod runs
// through the script, and stop when it fails: none lets the node pull.
// Each load runs before anything hands its image to a pod or to sandboxd,
// and before the chart's install (the warm pool parks pods of its image
// as soon as the worker starts). In the CI scripts it runs on every path,
// at the top level. kind load docker-image stays only for the aerolvm
// image they build (one platform, all of it in Docker).
func TestPodModeScriptsNeverLetTheNodePull(t *testing.T) {
	const load = `"$ROOT/scripts/kind-load-image.sh" "$cluster" "$%s" || exit 1`
	for _, sc := range []struct {
		script   string
		load     string   // the load line, %s for the image variable
		vars     []string // the image variables a pod runs
		topLevel bool     // the load is not inside a branch
	}{
		{"podmode.sh", load, []string{"sandbox_image", "curl_image"}, true},
		{"podmode-warm.sh", load, []string{"image"}, true},
		// Not in CI. An EKS run's machines pull for themselves.
		{"podmode-cluster.sh", `"$(dirname "${BASH_SOURCE[0]}")/../../scripts/kind-load-image.sh" "$cluster" "$%s" || exit 1`, []string{"image"}, false},
	} {
		lines := strings.Split(readRepoFile(t, "integration-tests", "k8s", sc.script), "\n")
		isCode := func(l string) bool { l = strings.TrimSpace(l); return l != "" && !strings.HasPrefix(l, "#") }
		install := -1
		for i, l := range lines {
			if isCode(l) && strings.Contains(l, "upgrade --install") {
				install = i
				break
			}
		}
		for _, v := range sc.vars {
			want := fmt.Sprintf(sc.load, v)
			var at []int
			for i, l := range lines {
				if strings.TrimSpace(l) == want {
					at = append(at, i)
				}
			}
			if len(at) != 1 {
				t.Errorf("%s loads $%s %d times, want once: %s", sc.script, v, len(at), want)
				continue
			}
			li := at[0]
			if sc.topLevel && lines[li] != want {
				t.Errorf("%s:%d loads $%s inside a branch, so not on every path: %q", sc.script, li+1, v, lines[li])
			}
			// The first line that hands the image to a pod or to sandboxd:
			// a create body, a pod's image:, a printf'd image: or the warm
			// pool's images.
			use := regexp.MustCompile(`"image":"'"\$` + v + `"'"|image: \$` + v + `\b|image: %s.*"\$` + v + `"|images=\{\$` + v + `\}`)
			first := -1
			for i, l := range lines {
				if isCode(l) && use.MatchString(l) {
					first = i
					break
				}
			}
			if first < 0 {
				t.Errorf("%s never hands $%s to a pod; this check reads the wrong variable", sc.script, v)
			} else if li > first {
				t.Errorf("%s:%d loads $%s after line %d already uses it: %s", sc.script, li+1, v, first+1, lines[first])
			}
			if install >= 0 && li > install {
				t.Errorf("%s:%d loads $%s after the install at line %d", sc.script, li+1, v, install+1)
			}
		}
		// Every create body names one of the images loaded above.
		body := regexp.MustCompile(`"image":"(?:'"\$\{?(\w+)\}?"')?`)
		for i, l := range lines {
			if !isCode(l) {
				continue
			}
			for _, m := range body.FindAllStringSubmatch(l, -1) {
				if m[1] == "" || !slices.Contains(sc.vars, m[1]) {
					t.Errorf("%s:%d creates a sandbox of an image it does not load: %s", sc.script, i+1, strings.TrimSpace(l))
				}
			}
			if strings.Contains(l, "kind load docker-image") || regexp.MustCompile(`nodes? pulls?`).MatchString(l) {
				t.Errorf("%s:%d still loads with kind load docker-image or lets the node pull: %s", sc.script, i+1, l)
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

// kind load docker-image fails for a pulled image on Docker 29's
// containerd image store, so a script hands kind a pulled image only
// through scripts/kind-load-image.sh. kind load docker-image stays for
// the images the scripts build themselves (one platform, all of it in
// Docker), listed here.
func TestPulledImagesReachKindThroughTheLoader(t *testing.T) {
	built := []string{
		`kind load docker-image --name "$cluster" "$registry/aerolvm:$tag"`,             // podmode-image.sh
		`kind load docker-image --name "$1" "ghcr.io/aerol-ai/aerolvm:$2"`,              // byoc-lab/lab.sh load_images
		`kind load docker-image "$lab_image" --name "$kind_cluster"`,                    // edgelab.sh, FROM scratch
		`kind load docker-image --name "$cluster" $(printf "ghcr.io/aerol-ai/%s:$tag "`, // k8s-dev.sh
	}
	root := filepath.Join("..", "..")
	seen := 0
	for _, dir := range []string{"integration-tests", "scripts"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".sh") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			for n, l := range strings.Split(string(b), "\n") {
				if !strings.Contains(l, "kind load docker-image") || strings.HasPrefix(strings.TrimSpace(l), "#") {
					continue
				}
				seen++
				if !slices.ContainsFunc(built, func(b string) bool { return strings.Contains(l, b) }) {
					t.Errorf("%s:%d hands kind an image with kind load docker-image; a pulled image goes through scripts/kind-load-image.sh: %s", rel, n+1, strings.TrimSpace(l))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < len(built) {
		t.Errorf("read %d kind load docker-image lines, fewer than the %d built-image ones listed: is the walk reading the scripts?", seen, len(built))
	}
	// The pulled images these scripts run, each loaded through the loader
	// and stopping the script when it fails.
	for file, loads := range map[string][]string{
		"integration-tests/byoc-lab/lab.sh": {
			`"$ROOT/scripts/kind-load-image.sh" "$B" "$dex_image" || die "loading $dex_image into $B"`,
			`"$ROOT/scripts/kind-load-image.sh" "$B" "$sandbox_image" || die "loading $sandbox_image into $B"`,
			`"$ROOT/scripts/kind-load-image.sh" "$B" "$python_image" || die "loading $python_image into $B"`,
		},
		"integration-tests/k8s/kubepod-driver.sh": {
			"for img in \"$toolbox_image\" \"$test_image\" \"$sandbox_image\"; do\n  \"$ROOT/scripts/kind-load-image.sh\" \"$cluster\" \"$img\" || exit 1\ndone",
		},
		"integration-tests/k8s/drills-local.sh": {
			`"$ROOT/scripts/kind-load-image.sh" "$kind_cluster" public.ecr.aws/docker/library/python:3.12-slim || exit 1`,
		},
	} {
		body := readRepoFile(t, strings.Split(file, "/")...)
		for _, want := range loads {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not load through the loader: %s", file, want)
			}
		}
	}
	// lab.sh loads the probe image before each probe pod and the fetch
	// pod, so twice, and each load stops the lab when it fails: the whole
	// line is counted, so one load that only warns is caught too.
	if n := strings.Count(readRepoFile(t, "integration-tests", "byoc-lab", "lab.sh"), `"$ROOT/scripts/kind-load-image.sh" "$B" "$python_image" || die "loading $python_image into $B"`); n != 2 {
		t.Errorf("lab.sh loads $python_image through the loader, stopping when it fails, %d times; want 2 (probe and fetcher_up)", n)
	}
}

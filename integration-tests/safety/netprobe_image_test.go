package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

// The network probe's image (packaging/images/netprobe.Dockerfile): verify
// names netprobe.ProgramPath in the command a sealed guest measures, so the
// image must put the program exactly there; the program asks /dev/nsm for
// its document, so it runs as root; and a release with no --images must
// build, sign and attest it with the other images, or verify's default
// image would not exist for that release.
func TestNetprobeImageShipsTheProbe(t *testing.T) {
	root := repoRoot(t)
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	dockerfile := read("packaging", "images", "netprobe.Dockerfile")
	for _, want := range []string{
		"COPY ${TARGETARCH}/aerolvm-netprobe " + netprobe.ProgramPath + "\n",
		`ENTRYPOINT ["` + netprobe.ProgramPath + `"]` + "\n",
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("netprobe.Dockerfile lacks %q", want)
		}
	}
	users := regexp.MustCompile(`(?m)^USER (\S+)`).FindAllStringSubmatch(dockerfile, -1)
	if len(users) == 0 || users[len(users)-1][1] != "0:0" {
		t.Errorf("netprobe.Dockerfile's last USER is %v, want 0:0: /dev/nsm is root's", users)
	}
	// The base works in its nonroot user's home; the probe runs as root.
	workdirs := regexp.MustCompile(`(?m)^WORKDIR (\S+)$`).FindAllStringSubmatch(dockerfile, -1)
	if len(workdirs) == 0 || workdirs[len(workdirs)-1][1] != "/" {
		t.Errorf("netprobe.Dockerfile's last WORKDIR is %v, want /: the base's is the nonroot user's home", workdirs)
	}
	// One base, one pin: the operator image's, so one bump moves both.
	fromRE := regexp.MustCompile(`(?m)^FROM (\S+)`)
	probeFrom := fromRE.FindStringSubmatch(dockerfile)
	opFrom := fromRE.FindStringSubmatch(read("packaging", "images", "operator.Dockerfile"))
	if probeFrom == nil || opFrom == nil || probeFrom[1] != opFrom[1] {
		t.Errorf("netprobe.Dockerfile builds on %v, the operator image on %v: want the same pinned base", probeFrom, opFrom)
	}

	script := read("scripts", "build-images.sh")
	defaults := regexp.MustCompile(`(?m) images="([a-z,-]+)"$`).FindStringSubmatch(script)
	if defaults == nil || !strings.Contains(","+defaults[1]+",", ",aerolvm-netprobe,") {
		t.Errorf("build-images.sh's default image list %v does not build aerolvm-netprobe: a release would not ship it", defaults)
	}
	for _, want := range []string{
		`[[ ",$images," == *,aerolvm-netprobe,* ]] && bins="$bins aerolvm-netprobe"`,
		"|aerolvm-netprobe) ;;",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("build-images.sh lacks %q", want)
		}
	}

	wf := read(".github", "workflows", "release.yml")
	build := job(wf, "build")
	// The probe's own step, from its name to the next step: other steps of
	// the job set CGO_ENABLED too, so the job as a whole proves nothing.
	head := `      - name: Build aerolvm-netprobe (Linux amd64 and arm64)
        if: matrix.goos == 'linux' && (matrix.goarch == 'amd64' || matrix.goarch == 'arm64')
`
	step := ""
	if i := strings.Index(build, head); i >= 0 {
		step = build[i:]
		if j := strings.Index(step[len(head):], "\n      - name: "); j >= 0 {
			step = step[:len(head)+j+1]
		}
	}
	if step == "" {
		t.Fatal("release.yml's build job has no aerolvm-netprobe step for linux amd64 and arm64")
	}
	for _, want := range []string{
		"        env:\n          CGO_ENABLED: \"0\"\n",
		"go build -trimpath -ldflags \"$LDFLAGS\" -o dist/aerolvm-netprobe_${{ matrix.suffix }} ./cmd/aerolvm-netprobe\n",
	} {
		if !strings.Contains(step, want) {
			t.Errorf("the aerolvm-netprobe build step lacks %q: the probe would not be static (its image has no libraries)\n%s", want, step)
		}
	}
	if n := strings.Count(step, "CGO_ENABLED"); n != 1 {
		t.Errorf("the aerolvm-netprobe build step sets CGO_ENABLED %d times, want once (to 0):\n%s", n, step)
	}
	images := job(wf, "images")
	for _, want := range []string{
		" aerolvm-netprobe:NETPROBE_DIGEST; do\n",
		"subject-name: ghcr.io/aerol-ai/aerolvm-netprobe\n          subject-digest: ${{ env.NETPROBE_DIGEST }}\n",
	} {
		if !strings.Contains(images, want) {
			t.Errorf("release.yml's images job lacks %q: the probe image would ship unsigned or unattested", want)
		}
	}
}

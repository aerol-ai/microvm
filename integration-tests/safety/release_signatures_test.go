package safety

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The release key's signature on checksums.txt and on the list of the
// release's image digests (internal/releasesig; plans/managed-sandbox-plane.md
// Phase 0 G9). Nodes take their upgrade hashes from checksums.txt and the
// operator runs only digests the list names, and both check the signature
// against internal/rootswap/release-keys.pub, so these pin how release.yml
// makes them: the key stays in one step of one job that can only read the
// repository, the signer is built from the tag with no restored cache, the
// signatures are checked against the keys the code trusts before they
// ship, a job with no key attaches them, and the mirror copies them.

// sigJob is a release.yml job with the fields these checks read.
type sigJob struct {
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	Environment any               `yaml:"environment"`
	Permissions map[string]string `yaml:"permissions"`
	Outputs     map[string]string `yaml:"outputs"`
	Env         map[string]string `yaml:"env"`
	Steps       []sigStep         `yaml:"steps"`
}

type sigStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

func readSigJobs(t *testing.T) (map[string]sigJob, string) {
	t.Helper()
	raw := readRepoFile(t, ".github", "workflows", "release.yml")
	var wf struct {
		Jobs map[string]sigJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	return wf.Jobs, raw
}

func sigNeeds(j sigJob) []string {
	switch n := j.Needs.(type) {
	case string:
		return []string{n}
	case []any:
		var out []string
		for _, v := range n {
			s, _ := v.(string)
			out = append(out, s)
		}
		return out
	}
	return nil
}

func stepAt(steps []sigStep, match func(sigStep) bool) int {
	return slices.IndexFunc(steps, match)
}

// namesSecret says whether anything in the job that can reach a step or
// an action names s: its if and env, and each step's.
func namesSecret(j sigJob, s string) bool {
	fields := []string{j.If}
	for _, v := range j.Env {
		fields = append(fields, v)
	}
	for _, st := range j.Steps {
		fields = append(fields, st.If, st.Uses, st.Run)
		for _, v := range st.Env {
			fields = append(fields, v)
		}
		for _, v := range st.With {
			fields = append(fields, v)
		}
	}
	return slices.ContainsFunc(fields, func(f string) bool { return strings.Contains(f, s) })
}

// releaseImages is each image the images job signs, by the name the
// operator looks it up under, and the GITHUB_ENV variable holding its
// digest, read from the images job's own Sign loop, so an image added there
// must reach the signed list too.
func releaseImages(t *testing.T, images sigJob) map[string]string {
	t.Helper()
	i := stepAt(images.Steps, func(s sigStep) bool { return s.Name == "Sign" })
	if i < 0 {
		t.Fatal("the images job has no Sign step")
	}
	loop := regexp.MustCompile(`for pair in ([^;]+); do`).FindStringSubmatch(images.Steps[i].Run)
	if loop == nil {
		t.Fatalf("the images job's Sign step has no `for pair in ...; do` loop:\n%s", images.Steps[i].Run)
	}
	out := map[string]string{}
	for _, pair := range strings.Fields(loop[1]) {
		name, env, ok := strings.Cut(pair, ":")
		if !ok {
			t.Fatalf("Sign loop pair %q is not <image>:<VAR>", pair)
		}
		out[name] = env
	}
	return out
}

func TestReleaseWorkflowSignsChecksumsAndImages(t *testing.T) {
	jobs, wf := readSigJobs(t)
	sign, ok := jobs["sign-release"]
	if !ok {
		t.Fatal("release.yml has no sign-release job")
	}
	if sign.Environment != "release" {
		t.Errorf("sign-release environment = %v, want release: the key is that environment's secret, behind its reviewer", sign.Environment)
	}
	if len(sign.Permissions) != 1 || sign.Permissions["contents"] != "read" {
		t.Errorf("sign-release permissions = %v, want contents: read alone: the job with the key never gets a token that can write", sign.Permissions)
	}
	// It signs checksums.txt as published, and the images' digests.
	if needs := sigNeeds(sign); !slices.Contains(needs, "release") || !slices.Contains(needs, "images") {
		t.Errorf("sign-release needs %v; it must need release and images", needs)
	}
	if sign.Outputs["signed"] != "${{ steps.signed.outputs.signed }}" {
		t.Errorf("sign-release outputs = %v; attach-release-signatures reads signed", sign.Outputs)
	}
	if sign.Env["HAVE_RELEASE_SIGNING_KEY"] != "${{ secrets.AEROLVM_ROOTD_SIGNING_KEY != '' }}" {
		t.Errorf("sign-release's job env must say only whether the key is set: HAVE_RELEASE_SIGNING_KEY = %q", sign.Env["HAVE_RELEASE_SIGNING_KEY"])
	}

	// The key's value reaches exactly one step, as its only env entry.
	const value = "${{ secrets.AEROLVM_ROOTD_SIGNING_KEY }}"
	keyStep := -1
	for i, s := range sign.Steps {
		for k, v := range s.Env {
			if strings.Contains(v, "secrets.") {
				if keyStep >= 0 || v != value || k != "RELEASE_SIGNING_KEY" || len(s.Env) != 1 {
					t.Errorf("step %q has env %s=%q; only the signing step may hold a secret, alone", s.Name, k, v)
				}
				keyStep = i
			}
		}
		for _, field := range []string{s.Run, s.If, s.Uses} {
			if strings.Contains(field, "secrets.") {
				t.Errorf("step %q names a secret outside its env", s.Name)
			}
		}
		for k, v := range s.With {
			if strings.Contains(v, "secrets.") {
				t.Errorf("step %q passes a secret to an action (%s)", s.Name, k)
			}
		}
	}
	if keyStep < 0 {
		t.Fatal("sign-release has no step with the signing key")
	}
	key := sign.Steps[keyStep]
	if key.If != "env.HAVE_RELEASE_SIGNING_KEY == 'true'" || key.Uses != "" {
		t.Errorf("the signing step must be a run step, skipped without the key: if %q, uses %q", key.If, key.Uses)
	}
	for _, want := range []string{
		`trap 'rm -f "$key"' EXIT`,
		`(umask 077 && printf '%s\n' "$RELEASE_SIGNING_KEY" > "$key")`,
		`"$RUNNER_TEMP/aerolvm-release-sign" -key "$key" -version "$VERSION" -checksums published/checksums.txt -out signed`,
	} {
		if !strings.Contains(key.Run, want) {
			t.Errorf("the signing step lacks %q:\n%s", want, key.Run)
		}
	}
	for _, bad := range []string{"go build", "go run", "go install", "gh ", "curl", "GH_TOKEN"} {
		if strings.Contains(key.Run, bad) {
			t.Errorf("the signing step runs %q: it must run the signer alone", bad)
		}
	}

	// Every image the images job signs is on the list, by its output.
	for name, env := range releaseImages(t, jobs["images"]) {
		if !strings.Contains(key.Run, `-image "`+name+`=$`+env+`"`) {
			t.Errorf("the signing step does not put %s ($%s) on the image list", name, env)
		}
		if got, want := sign.Env[env], "${{ needs.images.outputs."+name+" }}"; got != want {
			t.Errorf("sign-release env %s = %q, want %q", env, got, want)
		}
	}

	// Before the key: the tag check, the upstream refusal, a checkout of the
	// tag that keeps no token, Go with no restored cache, the signer's
	// build, and checksums.txt as the release serves it.
	at := func(match func(sigStep) bool) int { return stepAt(sign.Steps, match) }
	tag := at(func(s sigStep) bool { return strings.Contains(s.Run, `"$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+`) })
	refuse := at(func(s sigStep) bool { return s.Name == "Refuse unsigned release files upstream" })
	checkout := at(func(s sigStep) bool { return strings.HasPrefix(s.Uses, "actions/checkout@") })
	setupGo := at(func(s sigStep) bool { return strings.HasPrefix(s.Uses, "actions/setup-go@") })
	build := at(func(s sigStep) bool {
		return strings.TrimSpace(s.Run) == `go build -trimpath -o "$RUNNER_TEMP/aerolvm-release-sign" ./cmd/aerolvm-release-sign`
	})
	download := at(func(s sigStep) bool {
		return s.Run == `gh release download "$VERSION" --pattern checksums.txt --dir published`
	})
	for name, i := range map[string]int{"tag check": tag, "upstream refusal": refuse, "checkout": checkout, "setup-go": setupGo, "signer build": build, "checksums.txt download": download} {
		if i < 0 {
			t.Fatalf("sign-release has no %s step", name)
		}
	}
	if !(tag == 0 && refuse == 1 && refuse < checkout && checkout < setupGo && setupGo < build && build < keyStep && download < keyStep) {
		t.Errorf("sign-release steps out of order: tag %d, refusal %d, checkout %d, setup-go %d, build %d, download %d, key %d",
			tag, refuse, checkout, setupGo, build, download, keyStep)
	}
	if r := sign.Steps[refuse]; r.If != "env.HAVE_RELEASE_SIGNING_KEY != 'true' && github.repository == 'aerol-ai/microvm'" ||
		!strings.Contains(r.Run, "::error::") || !strings.Contains(r.Run, "exit 1") {
		t.Errorf("the refusal must fail aerol-ai/microvm's release without the key:\nif: %s\n%s", r.If, r.Run)
	}
	if !slices.ContainsFunc(sign.Steps, func(s sigStep) bool {
		return s.If == "env.HAVE_RELEASE_SIGNING_KEY != 'true' && github.repository != 'aerol-ai/microvm'" && strings.Contains(s.Run, "::warning::")
	}) {
		t.Error("sign-release must warn, not fail, on a fork without the key")
	}
	if c := sign.Steps[checkout]; c.With["ref"] != "${{ env.VERSION }}" || c.With["persist-credentials"] != "false" {
		t.Errorf("sign-release must check out the tag and keep no token: with %v", c.With)
	}
	if g := sign.Steps[setupGo]; g.With["cache"] != "false" {
		t.Errorf("sign-release's setup-go cache = %q, want false: the signer that reads the key is built from the tag alone", g.With["cache"])
	}
	if d := sign.Steps[download]; d.Env["GH_TOKEN"] != "${{ github.token }}" || d.Env["GH_REPO"] != "${{ github.repository }}" {
		t.Errorf("the checksums.txt download's env = %v, want the job's own read token", d.Env)
	}

	// After it: the key file removed whatever happened, then the check
	// nodes make, against the keys the code trusts.
	cleanup := at(func(s sigStep) bool {
		return s.If == "always()" && strings.TrimSpace(s.Run) == `rm -f "$RUNNER_TEMP/release-signing.key"`
	})
	verify := at(func(s sigStep) bool { return strings.Contains(s.Run, " -verify ") })
	upload := at(func(s sigStep) bool { return strings.HasPrefix(s.Uses, "actions/upload-artifact@") })
	say := at(func(s sigStep) bool { return s.ID == "signed" })
	if cleanup < 0 || cleanup < keyStep || !strings.Contains(key.Run, `key="$RUNNER_TEMP/release-signing.key"`) {
		t.Errorf("want an always() removal of the key file (%d) after the signing step (%d), for the file it writes", cleanup, keyStep)
	}
	if verify < 0 || verify < cleanup || !strings.Contains(sign.Steps[verify].Run,
		`"$RUNNER_TEMP/aerolvm-release-sign" -verify internal/rootswap/release-keys.pub -version "$VERSION" -checksums published/checksums.txt -dir signed`) {
		t.Errorf("sign-release must check the signatures against internal/rootswap/release-keys.pub after the key is gone (step %d)", verify)
	}
	if upload < 0 || upload < verify || sign.Steps[upload].With["name"] != "release-signatures" || sign.Steps[upload].With["if-no-files-found"] != "error" {
		t.Errorf("sign-release must upload release-signatures after the check (step %d)", upload)
	} else if strings.HasPrefix(sign.Steps[upload].With["name"], "dist-") {
		t.Error("the signatures' artifact must not be dist-*: the release job takes those into checksums.txt")
	}
	if say != len(sign.Steps)-1 || sign.Steps[say].Run != `echo "signed=$HAVE_RELEASE_SIGNING_KEY" >> "$GITHUB_OUTPUT"` {
		t.Error("sign-release must say whether it signed in its last step, once the check passed")
	}

	// The release key's other job is the only other one that names it
	// (TestReleaseWorkflowSignsTheRootHelper counts both).
	for name, j := range jobs {
		if name != "sign-rootd" && name != "sign-release" && namesSecret(j, "secrets.AEROLVM_ROOTD_SIGNING_KEY") {
			t.Errorf("job %s names the release signing key", name)
		}
	}
	if !strings.Contains(wf, "  sign-release:\n") {
		t.Error("release.yml has no sign-release job line")
	}
}

// images hands each digest to sign-release as a job output, from a step
// that runs after every image is signed and attested.
func TestReleaseImagesJobOutputsTheDigests(t *testing.T) {
	jobs, _ := readSigJobs(t)
	images := jobs["images"]
	want := releaseImages(t, images)
	if names := slices.Sorted(maps.Keys(want)); !slices.Equal(names, []string{"aerolvm", "aerolvm-edge", "aerolvm-netprobe", "aerolvm-operator", "aerolvm-runtime"}) {
		t.Errorf("the images job signs %v; the operator and this test know five images", names)
	}
	if len(images.Outputs) != len(want) {
		t.Errorf("images outputs = %v, want one per signed image", images.Outputs)
	}
	i := stepAt(images.Steps, func(s sigStep) bool { return s.ID == "digests" })
	if i < 0 {
		t.Fatal("the images job has no step with id digests")
	}
	if i != len(images.Steps)-1 || !strings.Contains(images.Steps[i].Run, `} >> "$GITHUB_OUTPUT"`) {
		t.Errorf("the digests step must be last and write GITHUB_OUTPUT:\n%s", images.Steps[i].Run)
	}
	for name, env := range want {
		if got := images.Outputs[name]; got != "${{ steps.digests.outputs."+name+" }}" {
			t.Errorf("images output %s = %q", name, got)
		}
		if !strings.Contains(images.Steps[i].Run, `echo "`+name+`=$`+env+`"`) {
			t.Errorf("the digests step does not output %s from $%s", name, env)
		}
	}
}

// attach-release-signatures alone writes the release, with no key.
func TestReleaseAttachesTheSignatures(t *testing.T) {
	jobs, _ := readSigJobs(t)
	attach, ok := jobs["attach-release-signatures"]
	if !ok {
		t.Fatal("release.yml has no attach-release-signatures job")
	}
	if needs := sigNeeds(attach); !slices.Equal(needs, []string{"sign-release"}) {
		t.Errorf("attach-release-signatures needs %v, want sign-release", needs)
	}
	if len(attach.Permissions) != 1 || attach.Permissions["contents"] != "write" {
		t.Errorf("attach-release-signatures permissions = %v, want contents: write alone", attach.Permissions)
	}
	if attach.Environment != nil || namesSecret(attach, "secrets.") {
		t.Error("attach-release-signatures must have no environment and no secret")
	}
	// No job-level if: a fork's unsigned release still passes it, so the
	// mirror that needs it runs.
	if attach.If != "" || attach.Env["SIGNED"] != "${{ needs.sign-release.outputs.signed }}" {
		t.Errorf("attach-release-signatures: if %q, SIGNED %q; want no if and its steps keyed on sign-release's signed", attach.If, attach.Env["SIGNED"])
	}
	dl := stepAt(attach.Steps, func(s sigStep) bool { return strings.HasPrefix(s.Uses, "actions/download-artifact@") })
	up := stepAt(attach.Steps, func(s sigStep) bool { return strings.Contains(s.Run, "gh release upload") })
	if dl < 0 || up < 0 || dl > up {
		t.Fatalf("attach-release-signatures must download the artifact (%d) and then upload it (%d)", dl, up)
	}
	if s := attach.Steps[dl]; s.With["name"] != "release-signatures" || s.If != "env.SIGNED == 'true'" {
		t.Errorf("the download step: with %v, if %q", s.With, s.If)
	}
	if s := attach.Steps[up]; s.If != "env.SIGNED == 'true'" ||
		s.Run != `gh release upload "$VERSION" signed/checksums.txt.sig signed/release-images.json signed/release-images.json.sig --clobber` ||
		s.Env["GH_TOKEN"] != "${{ github.token }}" {
		t.Errorf("the upload step must attach the three files with --clobber, with the job's token:\nif %q\n%s", s.If, s.Run)
	}
}

// The mirror copies every release file once each is checked against
// checksums.txt, and refuses an unlisted one: the three signature files
// are allowed by name, and the mirror waits until they are attached.
func TestReleaseMirrorWaitsForTheSignatures(t *testing.T) {
	jobs, _ := readSigJobs(t)
	mirror := jobs["mirror"]
	if !slices.Contains(sigNeeds(mirror), "attach-release-signatures") {
		t.Errorf("mirror needs %v; it must wait for attach-release-signatures", sigNeeds(mirror))
	}
	i := stepAt(mirror.Steps, func(s sigStep) bool { return strings.Contains(s.Run, "sha256sum --check --strict checksums.txt") })
	if i < 0 {
		t.Fatal("mirror has no checksums.txt check")
	}
	m := regexp.MustCompile(`(?s)grep -vxF (.*?) \|\| true\)`).FindStringSubmatch(mirror.Steps[i].Run)
	if m == nil {
		t.Fatalf("the mirror's unlisted-file check has changed shape:\n%s", mirror.Steps[i].Run)
	}
	var allowed []string
	for _, a := range regexp.MustCompile(`-e ("[^"]+"|\S+)`).FindAllStringSubmatch(m[1], -1) {
		allowed = append(allowed, a[1])
	}
	if want := []string{"checksums.txt", `"${VERSION}.intoto.jsonl"`, "checksums.txt.sig", "release-images.json", "release-images.json.sig"}; !slices.Equal(allowed, want) {
		t.Errorf("the mirror allows %q unlisted, want exactly %q", allowed, want)
	}
}

package safety

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// test.yml's kubernetes job installs the chart on kind three times, and
// each install builds sandboxd in a golang container (scripts/k8s-dev.sh).
// The container's Go build cache died with it, so each build compiled
// everything: 75-90 s, about 4 of the job's 26 minutes. The job now keeps
// that cache in a folder it restores from main's last run
// (AEROL_K8S_GOCACHE), with the image pinned to one digest. These checks
// keep the script and the job in step.

// k8sDevBuild runs scripts/k8s-dev.sh in a repository of the test's own,
// with go and docker faked and kind, kubectl and helm refusing to run.
// docker run records its arguments and exits 97, so the script stops right
// after the sandboxd build. It returns the output, the exit code, the
// docker run's arguments (nil when docker never ran) and every go call.
func k8sDevBuild(t *testing.T, env ...string) (string, int, []string, string) {
	t.Helper()
	needTools(t, "git")
	root := t.TempDir()
	if out, err := exec.Command("git", "-C", root, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	script := filepath.Join(root, "scripts", "k8s-dev.sh")
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte(readRepoFile(t, "scripts", "k8s-dev.sh")), 0o755); err != nil {
		t.Fatal(err)
	}
	bin, _ := fakeTools(t)
	logs := t.TempDir()
	dockerLog, goLog := filepath.Join(logs, "docker"), filepath.Join(logs, "go")
	stubs := map[string]string{
		"docker": fmt.Sprintf("#!/bin/sh\n{ echo CALL; printf '%%s\\n' \"$@\"; } >> %q\n[ \"$1\" = run ] && exit 97\nexit 0\n", dockerLog),
		"go":     fmt.Sprintf("#!/bin/sh\necho \"go $*\" >> %q\n[ \"$1 $2\" = 'env GOMODCACHE' ] && echo /fake/mod\nexit 0\n", goLog),
	}
	for n, body := range stubs {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", script)
	cmd.Dir = root
	cmd.Env = append(m4Environ(), append([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}, env...)...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("k8s-dev.sh: %v\n%s", err, out)
	}
	var run []string
	calls := strings.Split(readLog(t, dockerLog), "CALL\n")
	for _, c := range calls {
		if args := strings.Split(strings.TrimSuffix(c, "\n"), "\n"); args[0] == "run" {
			run = args
		}
	}
	return string(out), code, run, readLog(t, goLog)
}

// dockerFlagValues returns every value docker run was given for flag
// (-v or -e).
func dockerFlagValues(args []string, flag string) []string {
	var vals []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			vals = append(vals, args[i+1])
		}
	}
	return vals
}

// dockerRunImage is the image docker run starts: the argument before the
// `go build` it runs.
func dockerRunImage(args []string) string {
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "go" && args[i+1] == "build" {
			return args[i-1]
		}
	}
	return ""
}

func TestK8sDevKeepsTheGoCacheOnlyWhenAsked(t *testing.T) {
	pinned := "public.ecr.aws/docker/library/golang:1.26@sha256:" + strings.Repeat("ab", 32)
	cacheDir := filepath.Join(t.TempDir(), "not-yet", "go-build")
	for _, tc := range []struct {
		name      string
		env       []string
		wantCode  int
		wantMount string // the -v that gives the container its GOCACHE; "" for none
		wantImage string
		wantErr   string
	}{
		// As it always was: the cache is the container's own.
		{name: "unset", wantCode: 97, wantImage: "public.ecr.aws/docker/library/golang:" + goModGo(t)},
		{
			name:      "a folder",
			env:       []string{"AEROL_K8S_GOCACHE=" + cacheDir, "AEROL_K8S_GO_IMAGE=" + pinned},
			wantCode:  97,
			wantMount: cacheDir + ":/tmp/go-build",
			wantImage: pinned,
		},
		// Docker would take go-build as a named volume, made as root.
		{name: "relative", env: []string{"AEROL_K8S_GOCACHE=go-build"}, wantCode: 2, wantErr: "AEROL_K8S_GOCACHE is an absolute path, got go-build"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code, run, goCalls := k8sDevBuild(t, tc.env...)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d\n%s", code, tc.wantCode, out)
			}
			if tc.wantErr != "" {
				if !strings.Contains(out, tc.wantErr) {
					t.Errorf("output does not say %q:\n%s", tc.wantErr, out)
				}
				if run != nil || goCalls != "" {
					t.Errorf("refused, yet it built: docker run %q, go calls %q", run, goCalls)
				}
				return
			}
			if run == nil {
				t.Fatalf("docker run never ran\n%s", out)
			}
			if got := dockerRunImage(run); got != tc.wantImage {
				t.Errorf("sandboxd built in %q, want %q", got, tc.wantImage)
			}
			// The container's GOCACHE and module cache stay where they were.
			if envs := dockerFlagValues(run, "-e"); !slices.Contains(envs, "GOCACHE=/tmp/go-build") {
				t.Errorf("docker run -e %q has no GOCACHE=/tmp/go-build", envs)
			}
			var cacheMounts []string
			mounts := dockerFlagValues(run, "-v")
			for _, v := range mounts {
				if strings.HasSuffix(v, ":/tmp/go-build") {
					cacheMounts = append(cacheMounts, v)
				}
			}
			if !slices.Contains(mounts, "/fake/mod:/go/pkg/mod") {
				t.Errorf("docker run -v %q does not mount the module cache", mounts)
			}
			switch {
			case tc.wantMount == "" && len(cacheMounts) != 0:
				t.Errorf("no AEROL_K8S_GOCACHE, yet the build cache is mounted: %q", cacheMounts)
			case tc.wantMount != "" && !slices.Equal(cacheMounts, []string{tc.wantMount}):
				t.Errorf("build cache mounts %q, want just %q", cacheMounts, tc.wantMount)
			}
			if tc.wantMount != "" {
				// Made by the script as this user: a folder Docker makes
				// for a mount is root's, and the build runs as this user.
				dir := strings.TrimSuffix(tc.wantMount, ":/tmp/go-build")
				if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
					t.Errorf("the script did not make %s before the build: %v", dir, err)
				}
			}
		})
	}
}

// kindStep is the part of a test.yml step these checks read.
type kindStep struct {
	ID   string         `yaml:"id"`
	Name string         `yaml:"name"`
	If   string         `yaml:"if"`
	Uses string         `yaml:"uses"`
	With map[string]any `yaml:"with"`
	Env  map[string]any `yaml:"env"`
	Run  string         `yaml:"run"`

	ContinueOnError any `yaml:"continue-on-error"`
}

// kindWorkflow is test.yml as these checks read it.
type kindWorkflow struct {
	On          map[string]any `yaml:"on"`
	Permissions map[string]any `yaml:"permissions"`
	Jobs        map[string]struct {
		Permissions any        `yaml:"permissions"`
		Steps       []kindStep `yaml:"steps"`
	} `yaml:"jobs"`
}

func readTestWorkflow(t *testing.T) kindWorkflow {
	t.Helper()
	var wf kindWorkflow
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "test.yml")), &wf); err != nil {
		t.Fatalf("parse test.yml: %v", err)
	}
	return wf
}

func withString(s kindStep, key string) string {
	v, _ := s.With[key].(string)
	return v
}

func envString(s kindStep, key string) string {
	v, _ := s.Env[key].(string)
	return v
}

// yamlLines is a block scalar's lines (a cache step's paths or
// restore-keys), trimmed, without blank ones.
func yamlLines(s string) []string {
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// envPrefix is the VAR=value words before a shell command.
var envPrefix = regexp.MustCompile(`^([A-Z_][A-Z0-9_]*=\S*\s+)*`)

// runsK8sDev reports whether a step's script runs k8s-dev.sh (directly or
// through make), not merely names it.
func runsK8sDev(run string) bool {
	for _, l := range yamlLines(run) {
		l = envPrefix.ReplaceAllString(l, "")
		if strings.HasPrefix(l, "make k8s-dev") || strings.HasPrefix(l, "scripts/k8s-dev.sh") {
			return true
		}
	}
	return false
}

// The three sandboxd builds share one cache folder, restored before the
// first and saved after the last, keyed so that only a cache made with the
// same Go, the same golang image and the same CPU type comes back; and only
// pushes to main write it.
func TestKubernetesJobSharesOneGoCache(t *testing.T) {
	steps := readTestWorkflow(t).Jobs["kubernetes"].Steps
	if len(steps) == 0 {
		t.Fatal("test.yml has no kubernetes job")
	}
	find := func(match func(kindStep) bool) (int, kindStep) {
		for i, s := range steps {
			if match(s) {
				return i, s
			}
		}
		return -1, kindStep{}
	}
	usesAction := func(name string) func(kindStep) bool {
		return func(s kindStep) bool { return strings.HasPrefix(s.Uses, name+"@") }
	}
	goAt, goStep := find(usesAction("actions/setup-go"))
	imageAt, _ := find(func(s kindStep) bool { return s.ID == "golang" })
	restoreAt, restore := find(usesAction("actions/cache/restore"))
	saveAt, save := find(usesAction("actions/cache/save"))
	if goAt < 0 || imageAt < 0 || restoreAt < 0 || saveAt < 0 {
		t.Fatalf("the kubernetes job needs setup-go, a step with id golang, actions/cache/restore and actions/cache/save (at %d, %d, %d, %d)", goAt, imageAt, restoreAt, saveAt)
	}

	// setup-go's own cache uses one key for every Go job (go-tests' note):
	// it would restore another job's cache over the same folders.
	if goStep.ID != "go" || yamlScalar(goStep.With["cache"]) != "false\n" {
		t.Errorf("setup-go must have id go and cache: false, got id %q, cache %v", goStep.ID, goStep.With["cache"])
	}

	key := withString(restore, "key")
	for _, part := range []string{
		"${{ github.job }}-", "${{ runner.os }}", "${{ runner.arch }}",
		"${{ steps.go.outputs.go-version }}", "${{ steps.golang.outputs.digest }}",
		"${{ hashFiles('go.mod', 'go.sum') }}",
	} {
		if !strings.Contains(key, part) {
			t.Errorf("the cache key %q does not name %s", key, part)
		}
	}
	if !strings.HasSuffix(key, "-${{ github.sha }}") {
		t.Errorf("the cache key %q must end in the commit, so each push to main saves a new one", key)
	}
	restoreKeys := yamlLines(withString(restore, "restore-keys"))
	if len(restoreKeys) == 0 {
		t.Error("the restore step has no restore-keys: a new commit would never find main's cache")
	}
	for _, k := range restoreKeys {
		// Go's cache does not see the C headers cgo compiled against, so a
		// cache from another golang image must not come back.
		if !strings.HasPrefix(key, k) || !strings.HasSuffix(k, "-") || !strings.Contains(k, "${{ steps.golang.outputs.digest }}") {
			t.Errorf("restore key %q must be a prefix of %q that ends in - and keeps the image digest", k, key)
		}
	}
	if withString(save, "key") != key || withString(save, "path") != withString(restore, "path") {
		t.Errorf("save (key %q, path %q) must match restore (key %q, path %q)", withString(save, "key"), withString(save, "path"), key, withString(restore, "path"))
	}
	// go_cache_trim_test.go checks the trim before it, as for every Go
	// cache test.yml saves.
	if save.If != "${{ !cancelled() && github.event_name == 'push' && steps.trim.outputs.added != '0' }}" {
		t.Errorf("the save step runs on %q; only pushes to main may write the cache that pull requests read", save.If)
	}
	if restore.If != "" {
		t.Errorf("the restore step must always run, has if %q", restore.If)
	}

	// Every k8s-dev.sh run builds with the pinned image into the cache
	// folder both steps name, between the restore and the save.
	paths := yamlLines(withString(restore, "path"))
	builds := 0
	for i, s := range steps {
		if !runsK8sDev(s.Run) {
			continue
		}
		builds++
		dir := envString(s, "AEROL_K8S_GOCACHE")
		if dir == "" || !slices.Contains(paths, dir) {
			t.Errorf("%q: AEROL_K8S_GOCACHE %q is not one of the cached paths %q", s.Name, dir, paths)
		}
		if got := envString(s, "AEROL_K8S_GO_IMAGE"); got != "${{ steps.golang.outputs.image }}" {
			t.Errorf("%q: AEROL_K8S_GO_IMAGE is %q, want the pinned ${{ steps.golang.outputs.image }}", s.Name, got)
		}
		if i < restoreAt || i > saveAt {
			t.Errorf("%q (step %d) builds outside the restore (step %d) and the save (step %d)", s.Name, i, restoreAt, saveAt)
		}
	}
	if builds == 0 {
		t.Error("the kubernetes job runs k8s-dev.sh nowhere")
	}
	for _, p := range []string{"~/.cache/go-build", "~/go/pkg/mod"} {
		if !slices.Contains(paths, p) {
			t.Errorf("the cached paths %q leave out %s", paths, p)
		}
	}
	if !(goAt < imageAt && imageAt < restoreAt) {
		t.Errorf("setup-go (%d) and the image pin (%d) must come before the restore (%d): its key reads both", goAt, imageAt, restoreAt)
	}
	if saveAt != len(steps)-1 {
		t.Errorf("the save is step %d of %d; it must be last, after every build", saveAt, len(steps))
	}
}

// goModGo is go.mod's go line: the Go every CI job builds with.
func goModGo(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^go ([0-9][0-9.]*)$`).FindStringSubmatch(readRepoFile(t, "go.mod"))
	if m == nil {
		t.Fatal("go.mod has no go line")
	}
	return m[1]
}

// The workflow pins the image k8s-dev.sh would pull by its tag, reading the
// tag from the script itself: run its line and compare. The tag is go.mod's
// Go, so ECR Public and the mirror it falls back to serve the same Go.
func TestKubernetesJobPinsTheScriptsGoImage(t *testing.T) {
	needTools(t)
	m := regexp.MustCompile(`(?m)^go_image="\$\{AEROL_K8S_GO_IMAGE:-([^}]+)\}"$`).FindAllStringSubmatch(readRepoFile(t, "scripts", "k8s-dev.sh"), -1)
	if len(m) != 1 {
		t.Fatalf("scripts/k8s-dev.sh has %d go_image=\"${AEROL_K8S_GO_IMAGE:-...}\" lines, want 1", len(m))
	}
	def := m[0][1]
	if want := "public.ecr.aws/docker/library/golang:" + goModGo(t); def != want {
		t.Errorf("scripts/k8s-dev.sh builds in %q, want %q: the Go of go.mod's go line", def, want)
	}
	var step kindStep
	for _, s := range readTestWorkflow(t).Jobs["kubernetes"].Steps {
		if s.ID == "golang" {
			step = s
		}
	}
	var line string
	sc := bufio.NewScanner(strings.NewReader(step.Run))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); strings.HasPrefix(l, `image="$(sed `) {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("the golang step has no image=\"$(sed ...)\" line:\n%s", step.Run)
	}
	cmd := exec.Command("bash", "-c", line+"\nprintf %s \"$image\"")
	cmd.Dir = filepath.Join("..", "..")
	got, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	if string(got) != def {
		t.Errorf("the workflow reads image %q from k8s-dev.sh, whose default is %q", got, def)
	}
	for _, want := range []string{`pinned="$(scripts/pull-image.sh "$image")"`, "^sha256:[0-9a-f]{64}$", `echo "image=$pinned" >> "$GITHUB_OUTPUT"`} {
		if !strings.Contains(step.Run, want) {
			t.Errorf("the golang step does not contain %q", want)
		}
	}
}

// test.yml runs on every pull request, forks among them, and counts toward
// the OpenSSF Scorecard: every action pinned to a commit with a comment
// naming its version, a read-only token, and no trigger that runs a pull
// request's code with the base repository's rights.
func TestTestWorkflowKeepsItsScorecardPosture(t *testing.T) {
	uses := regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(\S+)(.*)$`)
	pinned := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)
	n := 0
	for i, l := range strings.Split(readRepoFile(t, ".github", "workflows", "test.yml"), "\n") {
		m := uses.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		n++
		if !pinned.MatchString(m[1]) || !regexp.MustCompile(`^\s+#\s+\S`).MatchString(m[2]) {
			t.Errorf("test.yml line %d: %q is not pinned to a full commit SHA with a # version comment", i+1, strings.TrimSpace(l))
		}
	}
	if n == 0 {
		t.Fatal("found no uses: lines in test.yml")
	}
	wf := readTestWorkflow(t)
	for _, trig := range []string{"pull_request_target", "workflow_run"} {
		if _, ok := wf.On[trig]; ok {
			t.Errorf("test.yml runs on %s", trig)
		}
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Errorf("test.yml's token permissions are %v, want only contents: read", wf.Permissions)
	}
	for name, job := range wf.Jobs {
		if job.Permissions != nil && strings.Contains(yamlScalar(job.Permissions), "write") {
			t.Errorf("job %s asks for a write permission: %v", name, job.Permissions)
		}
	}
}

package safety

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// test.yml's Go jobs (go-tests, go-race, kubernetes) save their caches
// from pushes to main, and each restores the last one. Go deletes a build
// cache entry only after 5 days unused, so each save carried 5 days of
// builds (2,948 MB for go-tests (rest)), and the repository went over
// GitHub's 10 GB. scripts/go-cache-trim.sh now marks the restored cache
// before the first go command and, before the save, deletes what no go
// command used. These checks keep the script working against the real go
// command, and every Go cache test.yml saves trimmed and saved only from
// pushes.

const goCacheTrimStamp = `"$RUNNER_TEMP/go-cache-trim.stamp"`

// goCacheTrim runs scripts/go-cache-trim.sh in dir with args. It returns
// the output, the exit code and what it wrote to GITHUB_OUTPUT.
func goCacheTrim(t *testing.T, dir string, args ...string) (string, int, string) {
	t.Helper()
	needTools(t)
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "go-cache-trim.sh"))
	if err != nil {
		t.Fatal(err)
	}
	ghOut := filepath.Join(t.TempDir(), "github-output")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{script}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GITHUB_OUTPUT="+ghOut)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("go-cache-trim.sh: %v\n%s", err, out)
	}
	written, _ := os.ReadFile(ghOut)
	return string(out), code, string(written)
}

// buildCacheEntries is every NN/HASH-a and NN/HASH-d in a Go build cache.
func buildCacheEntries(t *testing.T, cache string) []string {
	t.Helper()
	var names []string
	subs, _ := filepath.Glob(filepath.Join(cache, "[0-9a-f][0-9a-f]", "*-[ad]"))
	for _, s := range subs {
		names = append(names, strings.TrimPrefix(s, cache+string(os.PathSeparator)))
	}
	slices.Sort(names)
	return names
}

// writeModule writes files (slash paths) under a new temp folder and
// returns it.
func writeModule(t *testing.T, files map[string]string) string {
	t.Helper()
	mod := t.TempDir()
	for name, body := range files {
		p := filepath.Join(mod, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return mod
}

// runGo runs the go command in mod with cache as GOCACHE, offline and
// with no settings from the environment.
func runGo(t *testing.T, mod, cache string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = mod
	cmd.Env = append(os.Environ(), "GOCACHE="+cache, "GOENV=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off")
	cmd.WaitDelay = 5 * time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, out)
	}
}

func newEntries(before, after []string) []string {
	var added []string
	for _, e := range after {
		if !slices.Contains(before, e) {
			added = append(added, e)
		}
	}
	return added
}

// The property the jobs rely on, with the real go command: after the
// trim, building what the run built adds nothing (the cache is warm), and
// what the run did not build is gone. The entries were made minutes ago,
// as when main's last push saved the cache less than an hour before: the
// go command would not mark those as used unless start had set them back.
func TestGoCacheTrimKeepsWhatTheGoCommandUsed(t *testing.T) {
	needTools(t, "go")
	mod := writeModule(t, map[string]string{
		"go.mod": "module example.com/trim\n\ngo 1.22\n",
		"a/a.go": "package a\n\nfunc A() int { return 1 }\n",
		"b/b.go": "package b\n\nfunc B() int { return 2 }\n",
		"c/c.go": "package c\n\nfunc C() int { return 3 }\n",
	})
	cache := filepath.Join(t.TempDir(), "go-build")
	stamp := filepath.Join(t.TempDir(), "go-cache-trim.stamp")
	goBuild := func(pkgs ...string) {
		t.Helper()
		runGo(t, mod, cache, append([]string{"build"}, pkgs...)...)
	}

	goBuild("./a", "./b")
	if out, code, _ := goCacheTrim(t, mod, "start", stamp, cache); code != 0 {
		t.Fatalf("start: exit %d\n%s", code, out)
	}
	goBuild("./a")
	out, code, ghOut := goCacheTrim(t, mod, "trim", stamp, cache)
	if code != 0 {
		t.Fatalf("trim: exit %d\n%s", code, out)
	}
	// Everything ./a used was there: the run added nothing to save.
	if ghOut != "added=0\n" {
		t.Errorf("trim wrote %q to GITHUB_OUTPUT, want added=0\n%s", ghOut, out)
	}
	kept := buildCacheEntries(t, cache)
	goBuild("./a")
	if added := newEntries(kept, buildCacheEntries(t, cache)); len(added) != 0 {
		t.Errorf("the trim deleted entries ./a used: building it again added %d entries %q\n%s", len(added), added, out)
	}
	warm := buildCacheEntries(t, cache)
	goBuild("./b")
	if len(newEntries(warm, buildCacheEntries(t, cache))) == 0 {
		t.Errorf("the trim kept ./b's entries, which no go command used after start\n%s", out)
	}

	// A run that builds something new reports it, so the job saves.
	if out, code, _ := goCacheTrim(t, mod, "start", stamp, cache); code != 0 {
		t.Fatalf("start: exit %d\n%s", code, out)
	}
	goBuild("./c")
	out, code, ghOut = goCacheTrim(t, mod, "trim", stamp, cache)
	if code != 0 || ghOut == "added=0\n" || !strings.HasPrefix(ghOut, "added=") {
		t.Errorf("after building ./c, trim exit %d wrote %q, want added above 0\n%s", code, ghOut, out)
	}
}

// When the go command stores an output the cache already holds, it writes
// a new action entry (-a) and leaves the output (-d) alone, mtime and all
// (copyFile in cmd/go/internal/cache/cache.go). A push that changes a
// package's export data does this: the vet of that package has new inputs
// but often the same result. The trim must keep the old -d that the new
// -a names. If it deletes it, the -a is useless and the next run vets
// again, storing the -d anew.
func TestGoCacheTrimKeepsTheOutputsItsEntriesName(t *testing.T) {
	needTools(t, "go")
	mod := writeModule(t, map[string]string{
		"go.mod": "module example.com/trim\n\ngo 1.22\n",
		"a/a.go": "package a\n\nfunc A() int { return 1 }\n",
		"b/b.go": "package b\n\nimport \"example.com/trim/a\"\n\nfunc B() int { return a.A() + 1 }\n",
	})
	cache := filepath.Join(t.TempDir(), "go-build")
	stamp := filepath.Join(t.TempDir(), "go-cache-trim.stamp")

	runGo(t, mod, cache, "vet", "./b")
	if out, code, _ := goCacheTrim(t, mod, "start", stamp, cache); code != 0 {
		t.Fatalf("start: exit %d\n%s", code, out)
	}
	// A new exported name: a's export data changes, its vet result does not.
	src := filepath.Join(mod, "a", "a.go")
	f, err := os.OpenFile(src, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\nconst X = 1\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	runGo(t, mod, cache, "vet", "./b")
	out, code, _ := goCacheTrim(t, mod, "trim", stamp, cache)
	if code != 0 {
		t.Fatalf("trim: exit %d\n%s", code, out)
	}

	actions, _ := filepath.Glob(filepath.Join(cache, "[0-9a-f][0-9a-f]", "*-a"))
	if len(actions) == 0 {
		t.Fatal("the cache holds no action entries after go vet")
	}
	for _, a := range actions {
		body, err := os.ReadFile(a)
		if err != nil {
			t.Fatal(err)
		}
		fields := strings.Fields(string(body))
		if len(fields) < 3 || len(fields[2]) != 64 {
			t.Fatalf("%s is not an action entry: %q", a, body)
		}
		output := filepath.Join(cache, fields[2][:2], fields[2]+"-d")
		if _, err := os.Stat(output); err != nil {
			t.Errorf("the trim kept %s but deleted the output it names, %s\n%s", filepath.Base(a), filepath.Base(output), out)
		}
	}
	kept := buildCacheEntries(t, cache)
	runGo(t, mod, cache, "vet", "./b")
	if added := newEntries(kept, buildCacheEntries(t, cache)); len(added) != 0 {
		t.Errorf("vetting again after the trim stored %d entries %q: the trim deleted outputs the run had used\n%s", len(added), added, out)
	}
}

// markUsed is what the go command does to an entry it uses
// (cmd/go/internal/cache/cache.go): it sets the mtime to now, but only
// when the mtime is an hour old or more.
func markUsed(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if now := time.Now(); now.Sub(fi.ModTime()) >= time.Hour {
		if err := os.Chtimes(path, now, now); err != nil {
			t.Fatal(err)
		}
	}
}

// The trim's rules on a cache laid out by hand: which files are entries,
// what a program's folder entry is, what start must set back, what a
// module cache is, and that it never strays outside the folders it was
// given.
func TestGoCacheTrimRules(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "go-build")
	modcache := filepath.Join(root, "mod")
	stamp := filepath.Join(root, "go-cache-trim.stamp")
	days := time.Now().Add(-72 * time.Hour)
	minutes := time.Now().Add(-10 * time.Minute)
	hour := time.Now().Add(-59 * time.Minute)
	// An action entry (-a) names its output (-d) in its third field.
	output := strings.Repeat("c", 64)
	files := []struct {
		path string
		mod  time.Time
	}{
		{"go-build/README", days},
		{"go-build/trim.txt", days},
		{"go-build/testexpire.txt", days},
		{"go-build/fuzz/example.com/x/FuzzX/0a1b-a", days},
		{"go-build/00/unused-a", days},
		{"go-build/00/unused-d", days},
		{"go-build/00/used-a", days},
		{"go-build/00/used-d", days},
		// Saved less than an hour before this run: the go command marks it
		// only once start has set it back.
		{"go-build/0a/recent-a", minutes},
		{"go-build/0a/recentunused-a", minutes},
		// Used 59 minutes before this run: not an hour old, so start must
		// set it back too.
		{"go-build/0b/hour-a", hour},
		// Used by the run, and naming an output the run did not touch.
		{"go-build/bb/named-a", days},
		{"go-build/cc/" + output + "-d", days},
		// A cached program: a folder holding the binary.
		{"go-build/ff/prog-d/prog", days},
		{"go-build/ff/staleprog-d/prog", days},
		// Not one of the go command's 256 folders.
		{"go-build/zz/other-a", days},
		{"mod/cache/download/example.com/m/@v/v1.0.0.zip", days},
		{"mod/cache/download/example.com/m/@v/v1.0.0.mod", days},
		{"mod/example.com/m@v1.0.0/m.go", days},
	}
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f.path), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, f.mod, f.mod); err != nil {
			t.Fatal(err)
		}
	}
	named := filepath.Join(cache, "bb", "named-a")
	if err := os.WriteFile(named, []byte("v1 "+strings.Repeat("b", 64)+" "+output+" 1 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(named, days, days); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"go-build/ff/prog-d", "go-build/ff/staleprog-d"} {
		if err := os.Chtimes(filepath.Join(root, d), days, days); err != nil {
			t.Fatal(err)
		}
	}
	// The job's working folder holds a file named like an entry; an empty
	// build cache must not make the trim search it.
	work := filepath.Join(root, "work")
	empty := filepath.Join(root, "empty-go-build")
	for _, d := range []string{work, empty} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "x-a"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(work, "x-a"), days, days); err != nil {
		t.Fatal(err)
	}
	dirs := []string{cache, modcache, empty, filepath.Join(root, "missing")}

	out, code, _ := goCacheTrim(t, work, append([]string{"start", stamp}, dirs...)...)
	if code != 0 {
		t.Fatalf("start: exit %d\n%s", code, out)
	}
	for _, e := range []string{"00/used-a", "00/used-d", "0a/recent-a", "0b/hour-a", "bb/named-a", "ff/prog-d"} {
		markUsed(t, filepath.Join(cache, filepath.FromSlash(e)))
	}
	for _, f := range []string{filepath.Join(cache, "11", "new-a"), filepath.Join(modcache, "cache", "download", "example.com", "m", "@v", "v1.1.0.zip")} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, code, ghOut := goCacheTrim(t, work, append([]string{"trim", stamp}, dirs...)...)
	if code != 0 {
		t.Fatalf("trim: exit %d\n%s", code, out)
	}
	// One new build cache entry and one module download.
	if ghOut != "added=2\n" {
		t.Errorf("trim wrote %q to GITHUB_OUTPUT, want added=2\n%s", ghOut, out)
	}
	for _, tc := range []struct {
		path string
		kept bool
	}{
		{"go-build/00/used-a", true},
		{"go-build/00/used-d", true},
		{"go-build/0a/recent-a", true},
		{"go-build/0b/hour-a", true},
		{"go-build/bb/named-a", true},
		{"go-build/cc/" + output + "-d", true},
		{"go-build/ff/prog-d/prog", true},
		{"go-build/11/new-a", true},
		{"go-build/00/unused-a", false},
		{"go-build/00/unused-d", false},
		{"go-build/0a/recentunused-a", false},
		{"go-build/ff/staleprog-d", false},
		// Not entries: never deleted.
		{"go-build/README", true},
		{"go-build/trim.txt", true},
		{"go-build/testexpire.txt", true},
		{"go-build/fuzz/example.com/x/FuzzX/0a1b-a", true},
		{"go-build/zz/other-a", true},
		// A module cache is never trimmed.
		{"mod/cache/download/example.com/m/@v/v1.0.0.zip", true},
		{"mod/cache/download/example.com/m/@v/v1.0.0.mod", true},
		{"mod/example.com/m@v1.0.0/m.go", true},
		{"work/x-a", true},
	} {
		_, err := os.Stat(filepath.Join(root, filepath.FromSlash(tc.path)))
		if kept := err == nil; kept != tc.kept {
			t.Errorf("%s: kept %v, want %v\n%s", tc.path, kept, tc.kept, out)
		}
	}
}

func TestGoCacheTrimRefuses(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "no arguments", want: "usage:"},
		{name: "unknown mode", args: []string{"clean", filepath.Join(dir, "s"), dir}, want: "usage:"},
		{name: "relative stamp", args: []string{"start", "stamp", dir}, want: "STAMP must be an absolute path"},
		{name: "trim before start", args: []string{"trim", filepath.Join(dir, "never"), dir}, want: "start first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code, ghOut := goCacheTrim(t, dir, tc.args...)
			if code != 2 || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, want 2 saying %q:\n%s", code, tc.want, out)
			}
			if ghOut != "" {
				t.Errorf("refused, yet it wrote %q to GITHUB_OUTPUT", ghOut)
			}
		})
	}
}

// goCacheShellPaths is a cache step's paths as a shell command names them:
// ~/... as is, ${{ runner.temp }}/... as "$RUNNER_TEMP/...".
func goCacheShellPaths(t *testing.T, paths []string) string {
	t.Helper()
	var words []string
	for _, p := range paths {
		switch {
		case strings.HasPrefix(p, "~/"):
			words = append(words, p)
		case strings.HasPrefix(p, "${{ runner.temp }}/"):
			words = append(words, `"$RUNNER_TEMP/`+strings.TrimPrefix(p, "${{ runner.temp }}/")+`"`)
		default:
			t.Errorf("cache path %q is neither under ~/ nor under ${{ runner.temp }}/", p)
		}
	}
	return strings.Join(words, " ")
}

// Every Go cache test.yml saves is marked right after its restore, before
// any go command runs, and trimmed right before its save, over the same
// folders. Only pushes save, and only when the run added something. The
// mark and the trim run on pushes only too: a pull request never saves,
// so they would only make its jobs slower. Both may fail without failing
// the job. No step uses actions/cache itself: its post step saves on pull
// requests too, forks among them.
func TestEveryGoCacheSaveIsTrimmedAndPushOnly(t *testing.T) {
	wf := readTestWorkflow(t)
	saves := 0
	for name, job := range wf.Jobs {
		steps := job.Steps
		for i, s := range steps {
			if strings.HasPrefix(s.Uses, "actions/cache@") {
				t.Errorf("%s: step %q uses actions/cache, which saves on pull requests too: use actions/cache/restore and a push-only actions/cache/save", name, s.Name)
			}
			if !strings.HasPrefix(s.Uses, "actions/cache/save@") {
				continue
			}
			saves++
			restoreAt := slices.IndexFunc(steps, func(r kindStep) bool {
				return strings.HasPrefix(r.Uses, "actions/cache/restore@") && withString(r, "key") == withString(s, "key")
			})
			if restoreAt < 0 || restoreAt+1 >= i {
				t.Errorf("%s: the save %q has no restore with its key before it, and a step between", name, s.Name)
				continue
			}
			if withString(steps[restoreAt], "path") != withString(s, "path") {
				t.Errorf("%s: the restore and the save name different paths", name)
			}
			paths := goCacheShellPaths(t, yamlLines(withString(s, "path")))
			mark, trim := steps[restoreAt+1], steps[i-1]
			if want := "scripts/go-cache-trim.sh start " + goCacheTrimStamp + " " + paths; strings.TrimSpace(mark.Run) != want || mark.If != "github.event_name == 'push'" {
				t.Errorf("%s: the step right after the restore must run on every push, if github.event_name == 'push'\n  %s\ngot %q (if %q)", name, want, mark.Run, mark.If)
			}
			if want := "scripts/go-cache-trim.sh trim " + goCacheTrimStamp + " " + paths; strings.TrimSpace(trim.Run) != want || trim.ID != "trim" || trim.If != "${{ !cancelled() && github.event_name == 'push' }}" {
				t.Errorf("%s: the step right before the save must have id trim, if ${{ !cancelled() && github.event_name == 'push' }} and run\n  %s\ngot id %q, if %q, run %q", name, want, trim.ID, trim.If, trim.Run)
			}
			// A bug in the cache tool must never stop the tests, or main
			// would quietly lose its race tests. A failed mark leaves no
			// stamp, the trim then refuses and writes no added=, and a
			// missing added= skips the save.
			for _, st := range []kindStep{mark, trim} {
				if st.ContinueOnError != true {
					t.Errorf("%s: step %q has continue-on-error %v, want true: a failure in it would skip the job's tests", name, st.Name, st.ContinueOnError)
				}
			}
			if want := "${{ !cancelled() && github.event_name == 'push' && steps.trim.outputs.added != '0' }}"; s.If != want {
				t.Errorf("%s: the save runs on %q, want %q: only pushes to main write the caches pull requests read, and a run that added nothing has nothing to save", name, s.If, want)
			}
			if i != len(steps)-1 {
				t.Errorf("%s: the save is step %d of %d; it must be last, after every go command", name, i+1, len(steps))
			}
		}
	}
	if saves == 0 {
		t.Fatal("test.yml saves no Go cache: the check reads nothing")
	}

	// A change to the script runs the jobs that use it.
	var filters map[string][]string
	for _, s := range wf.Jobs["paths"].Steps {
		if s.ID == "filter" {
			if err := yaml.Unmarshal([]byte(withString(s, "filters")), &filters); err != nil {
				t.Fatalf("parse the paths filters: %v", err)
			}
		}
	}
	for _, f := range []string{"go_main", "kubernetes"} {
		if !slices.Contains(filters[f], "scripts/go-cache-trim.sh") {
			t.Errorf("the %s paths filter does not name scripts/go-cache-trim.sh", f)
		}
	}
}

// keepaliveWorkflow is test.yml as the keep-alive check reads it: each
// job's needs, if, permissions, matrix groups and steps.
type keepaliveWorkflow struct {
	Jobs map[string]struct {
		Needs       any    `yaml:"needs"`
		If          string `yaml:"if"`
		Permissions any    `yaml:"permissions"`
		Strategy    struct {
			Matrix struct {
				Include []map[string]any `yaml:"include"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []kindStep `yaml:"steps"`
	} `yaml:"jobs"`
}

// GitHub evicts the caches used longest ago once the repository is over
// 10 GB. The go-cache-keepalive job looks up the newest cache of every
// kind test.yml saves, after the saves, so the copies a newer one replaced
// go first and not the cache of a job that runs on few pushes, such as
// kubernetes. A lookup only counts when it names the same paths as the
// save, and it must never download.
func TestNewestGoCachesAreKeptAlive(t *testing.T) {
	var wf keepaliveWorkflow
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github", "workflows", "test.yml")), &wf); err != nil {
		t.Fatalf("parse test.yml: %v", err)
	}
	keep, ok := wf.Jobs["go-cache-keepalive"]
	if !ok {
		t.Fatal("test.yml has no go-cache-keepalive job")
	}
	if want := "${{ !cancelled() && github.event_name == 'push' }}"; keep.If != want {
		t.Errorf("go-cache-keepalive runs on %q, want %q: after every push's saves, whether or not a test failed", keep.If, want)
	}
	if keep.Permissions != nil {
		t.Errorf("go-cache-keepalive asks for permissions %v: a lookup needs none beyond the workflow's read-only token", keep.Permissions)
	}

	// Every kind of cache a save writes: its key up to the runner's
	// architecture, with the job's id and each matrix group filled in.
	want := map[string]string{} // key prefix -> paths
	for name, job := range wf.Jobs {
		for _, s := range job.Steps {
			if !strings.HasPrefix(s.Uses, "actions/cache/save@") {
				continue
			}
			key := withString(s, "key")
			const arch = "${{ runner.arch }}-"
			at := strings.Index(key, arch)
			if at < 0 || !strings.HasPrefix(key, "${{ github.job }}-") {
				t.Errorf("%s: the save key %q does not start with ${{ github.job }}- and name ${{ runner.arch }}", name, key)
				continue
			}
			prefix := strings.Replace(key[:at+len(arch)], "${{ github.job }}", name, 1)
			if !slices.Contains(needsList(keep.Needs), name) {
				t.Errorf("go-cache-keepalive does not need %s, so it can look up the cache before %s saves it", name, name)
			}
			if !strings.Contains(prefix, "${{ matrix.group }}") {
				want[prefix] = withString(s, "path")
				continue
			}
			if len(job.Strategy.Matrix.Include) == 0 {
				t.Errorf("%s: the save key names ${{ matrix.group }}, but the job has no matrix groups", name)
			}
			for _, inc := range job.Strategy.Matrix.Include {
				group, _ := inc["group"].(string)
				want[strings.Replace(prefix, "${{ matrix.group }}", group, 1)] = withString(s, "path")
			}
		}
	}
	if len(want) == 0 {
		t.Fatal("test.yml saves no Go cache: the check reads nothing")
	}

	got := map[string]string{}
	for _, s := range keep.Steps {
		prefix := withString(s, "restore-keys")
		switch {
		case !strings.HasPrefix(s.Uses, "actions/cache/restore@"):
			t.Errorf("go-cache-keepalive step %q does not use actions/cache/restore", s.Name)
		case yamlScalar(s.With["lookup-only"]) != "true\n":
			t.Errorf("go-cache-keepalive step %q is not lookup-only: it would download the cache", s.Name)
		case withString(s, "key") != "go-cache-keepalive-${{ github.sha }}":
			t.Errorf("go-cache-keepalive step %q looks up key %q, want go-cache-keepalive-${{ github.sha }}, which no save writes", s.Name, withString(s, "key"))
		}
		if _, dup := got[prefix]; dup {
			t.Errorf("go-cache-keepalive looks up %q twice", prefix)
		}
		got[prefix] = withString(s, "path")
	}
	for prefix, paths := range want {
		gotPaths, ok := got[prefix]
		switch {
		case !ok:
			t.Errorf("go-cache-keepalive never looks up %q: that cache can be evicted before the copies it replaced", prefix)
		case gotPaths != paths:
			t.Errorf("go-cache-keepalive looks up %q with paths %q, the save writes %q: another version, so the lookup finds nothing", prefix, gotPaths, paths)
		}
	}
	for prefix := range got {
		if _, ok := want[prefix]; !ok {
			t.Errorf("go-cache-keepalive looks up %q, which no save writes", prefix)
		}
	}
}

// needsList is a job's needs: one job id, or a list of them.
func needsList(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var ids []string
		for _, id := range v {
			if s, ok := id.(string); ok {
				ids = append(ids, s)
			}
		}
		return ids
	}
	return nil
}

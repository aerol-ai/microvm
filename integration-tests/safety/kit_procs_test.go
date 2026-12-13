package safety

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The kits' process helpers (review of #1823). Every process tree the EKS
// kits stop is walked with child_pids (helm-fetch.sh, and its copy in
// m1/m1-lib.sh), and the leaked port-forward that run.sh and cell.sh clear
// is found with kill_matching (lib/common.sh, and its copy in k8s/lib.sh).
// Both read ps, which macOS and Linux both have. They used pgrep -P and
// pkill -f, which a Linux host without procps lacks: there the walk found
// no child, so a peak drill outlived its run, and nothing was said.

// toolsOnlyPath is a folder of links to the named tools and nothing else:
// a PATH for a host without pgrep and pkill (or without ps too).
func toolsOnlyPath(t *testing.T, tools ...string) string {
	t.Helper()
	bin := t.TempDir()
	for _, tool := range tools {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not on PATH", tool)
		}
		if err := os.Symlink(p, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// runWithPath runs script with bash, PATH set to path and OUT to a new
// folder. It returns stdout, stderr and OUT.
func runWithPath(t *testing.T, script, path string) (string, string, string) {
	t.Helper()
	out := t.TempDir()
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(cleanEnviron(), "PATH="+path, "OUT="+out)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String(), out
}

// child_pids lists a process's children on a host without pgrep, and the
// grandchildren are not among them. Without ps too, it says so and fails,
// and lists nothing.
func TestChildPidsWorksWithoutPgrep(t *testing.T) {
	needTools(t, "ps", "sleep")
	for _, src := range []string{"helm-fetch.sh", "m1/m1-lib.sh"} {
		t.Run(src, func(t *testing.T) {
			// A parent with two children; the first has a child of its own.
			script := shellFunc(t, src, "child_pids") + `
bash -c 'bash -c "sleep 30 & echo \$! > $0/g; wait" "$0" & echo $! > "$0/a"; sleep 30 & echo $! > "$0/b"; wait' "$OUT" & p=$!
for ((i = 0; i < 50; i++)); do [[ -s "$OUT/a" && -s "$OUT/b" && -s "$OUT/g" ]] && break; sleep 0.1; done
kids="$(child_pids "$p")"; rc=$?
echo "rc=$rc kids=" $kids
read -r a < "$OUT/a"; read -r b < "$OUT/b"; read -r g < "$OUT/g"
kill "$g" "$a" "$b" "$p" 2>/dev/null
echo "want=$a $b"
`
			for _, tc := range []struct {
				name, path string
				works      bool
			}{
				{"no pgrep", toolsOnlyPath(t, "bash", "ps", "sleep"), true},
				{"no pgrep and no ps", toolsOnlyPath(t, "bash", "sleep"), false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					stdout, stderr, _ := runWithPath(t, script, tc.path)
					m := regexp.MustCompile(`rc=(\d+) kids= ?(.*)\nwant=(.*)\n`).FindStringSubmatch(stdout)
					if m == nil {
						t.Fatalf("no result:\n%s\n%s", stdout, stderr)
					}
					got, want := strings.Fields(m[2]), strings.Fields(m[3])
					slices.Sort(got)
					slices.Sort(want)
					if tc.works {
						if m[1] != "0" || !slices.Equal(got, want) {
							t.Errorf("child_pids: exit %s, children %v, want %v (not the grandchild)\n%s", m[1], got, want, stderr)
						}
						return
					}
					if m[1] != "1" || len(got) != 0 || !strings.Contains(stderr, "cannot list processes (ps failed), so what runs under PID") {
						t.Errorf("without ps: exit %s, children %v, stderr %q; want exit 1, none, and the reason", m[1], got, stderr)
					}
				})
			}
		})
	}
}

// kill_matching stops the processes whose whole command line matches, and
// no other, on a host without pkill. Without ps too, it says so, fails,
// and stops nothing.
func TestKillMatchingWorksWithoutPkill(t *testing.T) {
	needTools(t, "ps", "sleep")
	// Sleep lengths no other process uses: the target and a bystander whose
	// command line holds the target's.
	marker := fmt.Sprintf("%d.%03d", 60+os.Getpid()%30, time.Now().Nanosecond()/1e6)
	for _, src := range []string{"../lib/common.sh", "lib.sh"} {
		t.Run(src, func(t *testing.T) {
			pattern := "^sleep " + regexp.QuoteMeta(marker) + "$"
			// 143 is TERM (kill_matching's); 137 is the KILL below, so the
			// process was still running.
			script := shellFunc(t, src, "kill_matching") + `
sleep ` + marker + ` & v=$!
sleep ` + marker + `1 & b=$!
sleep 0.3
kill_matching '` + pattern + `'; echo "rc=$?"
sleep 0.3
kill -KILL "$v" "$b" 2>/dev/null
wait "$v"; echo "target=$?"
wait "$b"; echo "bystander=$?"
`
			for _, tc := range []struct {
				name, path, want string
				reason           bool
			}{
				{"no pkill", toolsOnlyPath(t, "bash", "ps", "sleep"), "rc=0\ntarget=143\nbystander=137\n", false},
				{"no pkill and no ps", toolsOnlyPath(t, "bash", "sleep"), "rc=1\ntarget=137\nbystander=137\n", true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					stdout, stderr, _ := runWithPath(t, script, tc.path)
					if stdout != tc.want {
						t.Errorf("got\n%swant\n%s%s", stdout, tc.want, stderr)
					}
					if has := strings.Contains(stderr, "cannot list processes (ps failed), so nothing matching"); has != tc.reason {
						t.Errorf("stderr %q: the reason shown %v, want %v", stderr, has, tc.reason)
					}
				})
			}
		})
	}
}

// kill_matching spares its own shell and every shell above it, as pkill
// does on macOS, even when their command lines hold the pattern. Here the
// outer shell holds it because it started the target (as the operator's
// zsh -c '… port-forward …; ./k8s/cell.sh drills' does), and the inner one
// holds it as text; its subshell is a fork of it, with the same command
// line. Before, only $$ was spared: the call in the inner shell sent TERM
// to the outer one, and the call in the subshell to itself. It runs under
// the bash on PATH and under /bin/bash when that is bash 3 (macOS's 3.2,
// which has no $BASHPID): run.sh sources lib/common.sh under whatever bash
// the operator has.
func TestKillMatchingSparesTheShellsAboveIt(t *testing.T) {
	needTools(t, "ps", "sleep")
	for _, src := range []string{"../lib/common.sh", "lib.sh"} {
		t.Run(src, func(t *testing.T) {
			for _, leg := range bashLegs(t) {
				t.Run(leg.name, func(t *testing.T) {
					if leg.skip != "" {
						t.Skip(leg.skip)
					}
					// A sleep length no other process uses, so only this
					// test's processes match (never the shell that runs go test).
					marker := fmt.Sprintf("%d.%d", 60+os.Getpid()%30, time.Now().UnixNano()%1e9)
					pattern := "sleep " + regexp.QuoteMeta(marker)
					out := t.TempDir()
					script := shellFunc(t, src, "kill_matching") + `
export -f kill_matching
sleep ` + marker + ` & v=$!
echo "$v" > "$OUT/target"
sleep 0.3
bash -c '( kill_matching "$0" ); echo "sub=$?"; kill_matching "$0"; echo "rc=$?"; : sleep ` + marker + `' '` + pattern + `'
echo "outer=alive"
kill -KILL "$v" 2>/dev/null
wait "$v"; echo "target=$?"
`
					// The target, when the outer shell was stopped before its own kill.
					t.Cleanup(func() {
						if b, err := os.ReadFile(filepath.Join(out, "target")); err == nil {
							if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
								killIfStillMarked(n, "sleep "+marker)
							}
						}
					})
					cmd := exec.Command(leg.bash, "-c", script)
					// sh: under bash 3.2, kill_matching asks a sh for its shell's PID.
					cmd.Env = append(cleanEnviron(), "PATH="+toolsWithBash(t, leg.bash, "ps", "sleep", "sh"), "OUT="+out)
					var stdout, stderr bytes.Buffer
					cmd.Stdout, cmd.Stderr = &stdout, &stderr
					err := cmd.Run()
					// 143: the target got kill_matching's TERM, not the KILL above.
					if want := "sub=0\nrc=0\nouter=alive\ntarget=143\n"; err != nil || stdout.String() != want {
						t.Errorf("outer shell: %v; got\n%swant\n%s%s", err, stdout.String(), want, stderr.String())
					}
				})
			}
		})
	}
}

// bashLeg is a bash to run a kit helper under; skip, when set, says why
// this machine has no such bash.
type bashLeg struct{ name, bash, skip string }

// bashLegs: the bash on PATH, and /bin/bash when it is bash 3.
func bashLegs(t *testing.T) []bashLeg {
	t.Helper()
	onPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not on PATH")
	}
	old := bashLeg{name: "bin bash 3", bash: "/bin/bash"}
	if out, err := exec.Command("/bin/bash", "-c", `echo "${BASH_VERSINFO[0]}"`).Output(); err != nil {
		old.skip = "no /bin/bash here: " + err.Error()
	} else if v := strings.TrimSpace(string(out)); v != "3" {
		old.skip = "/bin/bash is bash " + v + ", not 3.x (macOS ships 3.2)"
	}
	return []bashLeg{{name: "PATH bash", bash: onPath}, old}
}

// toolsWithBash is toolsOnlyPath with bash taken from the given file.
func toolsWithBash(t *testing.T, bash string, tools ...string) string {
	t.Helper()
	bin := toolsOnlyPath(t, tools...)
	if err := os.Symlink(bash, filepath.Join(bin, "bash")); err != nil {
		t.Fatal(err)
	}
	return bin
}

// Each helper has two copies, because the scripts that use them cannot
// source one file (m1-lib.sh is copied into the run's state folder, and
// run.sh and cell.sh source different libraries). The copies stay the same.
func TestKitProcessHelperCopiesMatch(t *testing.T) {
	for _, c := range []struct{ fn, a, b string }{
		{"child_pids", "helm-fetch.sh", "m1/m1-lib.sh"},
		{"kill_matching", "../lib/common.sh", "lib.sh"},
	} {
		if a, b := shellFunc(t, c.a, c.fn), shellFunc(t, c.b, c.fn); a != b {
			t.Errorf("%s differs between %s and %s:\n%s\n%s", c.fn, c.a, c.b, a, b)
		}
	}
}

// inSingleQuotes reports whether byte at of a shell line is inside single
// quotes. A ' inside double quotes ("can't") or after a backslash (it\'s)
// is a plain character, not a quote: counting every ' took the pgrep after
// say "can't stop it"; for one sent to a pod, and let it through. Inside
// $( … ) quoting starts again, even within double quotes, so the stack
// holds one entry per open quote, $( or (.
func inSingleQuotes(line string, at int) bool {
	const code, double, single = 0, 1, 2
	stack := []int{code}
	for i := 0; i < at && i < len(line); i++ {
		c, top := line[i], stack[len(stack)-1]
		switch {
		case top == single:
			if c == '\'' {
				stack = stack[:len(stack)-1]
			}
		case c == '\\':
			i++ // the next character is plain
		case c == '$' && i+1 < len(line) && line[i+1] == '(':
			stack = append(stack, code)
			i++
		case top == double:
			if c == '"' {
				stack = stack[:len(stack)-1]
			}
		case c == '"':
			stack = append(stack, double)
		case c == '\'':
			stack = append(stack, single)
		case c == '(':
			stack = append(stack, code)
		case c == ')' && len(stack) > 1:
			stack = stack[:len(stack)-1]
		}
	}
	return stack[len(stack)-1] == single
}

func TestInSingleQuotes(t *testing.T) {
	for _, tc := range []struct {
		line string
		in   bool
	}{
		{`kubectl exec "$pod" -- sh -c 'pgrep -f sandboxd'`, true},
		{`ssh n 'echo "x"; pgrep -f y'`, true},
		{`echo "it's" 'pgrep -f y'`, true},
		// c6.sh: the quotes in $( … ) are quotes again, inside "…".
		{`say "gw: $(kubectl exec "$P" -- sh -c 'p=$(pgrep -f x | head -1)')"`, true},
		{`say "can't stop it"; pgrep -f x`, false},
		{`echo "$(pgrep -f x)"`, false},
		{`n=$((1 + 2)); pgrep -f x`, false},
		{`echo it\'s; pgrep -f x`, false},
		{`echo 'a'; pgrep -f x`, false},
		{`sh -c "pgrep -f x"`, false},
		{`pgrep -f x`, false},
	} {
		if got := inSingleQuotes(tc.line, strings.Index(tc.line, "pgrep")); got != tc.in {
			t.Errorf("%s: pgrep inside single quotes %v, want %v", tc.line, got, tc.in)
		}
	}
}

// remotePgrepOK: pgrep and pkill that run on a machine the harness made,
// not on the operator's. There procps is installed: the nodes' Ubuntu and
// Amazon Linux images have it, and the aerolvm image installs it
// (packaging/images/aerolvm.Dockerfile). A path ending in / is a folder.
var remotePgrepOK = map[string]string{
	"k8s/fckind/":     "userdata.sh and the files it sources run on the kind EC2 machine",
	"upgrade-gate.sh": "pgrep -fc 'sandboxd --version'", // in the NODESTATE heredoc, run on each node
}

// No script of the harness runs pgrep or pkill on the operator's machine,
// which may not have them (a Linux host without procps): child_pids and
// kill_matching do the same from ps. One inside single quotes is sent to a
// node or pod (kubectl exec … sh -c '…') and is left alone, as are the
// lines in remotePgrepOK. Comment lines are skipped.
func TestKitScriptsDoNotNeedPgrep(t *testing.T) {
	root := integrationDir(t)
	call := regexp.MustCompile(`\bp(grep|kill)\b`)
	var bad []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".tf", ".build", "reports", "testdata", "node_modules", ".state":
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if !strings.HasSuffix(path, ".sh") || remotePgrepOK[filepath.Dir(rel)+"/"] != "" {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for n := 1; sc.Scan(); n++ {
			code := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(code, "#") || (remotePgrepOK[rel] != "" && strings.Contains(code, remotePgrepOK[rel])) {
				continue
			}
			for _, m := range call.FindAllStringIndex(code, -1) {
				if !inSingleQuotes(code, m[0]) {
					bad = append(bad, rel+":"+strconv.Itoa(n)+": "+code)
					break
				}
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("pgrep or pkill on the operator's machine (find children with child_pids from k8s/helm-fetch.sh or m1/m1-lib.sh; stop by command line with kill_matching from lib/common.sh or k8s/lib.sh):\n  %s", strings.Join(bad, "\n  "))
	}
}

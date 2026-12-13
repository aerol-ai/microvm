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
				if strings.Count(code[:m[0]], "'")%2 == 0 {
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

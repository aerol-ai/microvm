package safety

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// spa-bench.py keeps every counted create's Server-Timing stages, not only
// the first one's, and prints each stage's p50 and p90 per set of creates
// (cold, template, warm), then the time split: the client round trip, the
// worker's time (the create stage), the hop (cluster_forward less create)
// and the cluster's cost (cluster_place + cluster_reserve +
// cluster_promote + hop). The warm verdict's bar stays end to end; an INFO
// line after it gives the worker's and the cluster's p50s. On EKS the warm
// p50 was 98-102 ms against the 100 ms bar (86 ms on kind), and one
// create's stages could not say where the time went.

// spaRun runs spa-bench.py's phase against the stand-in, with its waits cut
// to nothing; it returns the output and the home folder (its JSON file).
func spaRun(t *testing.T, s *m2StandIn, args ...string) (string, string) {
	t.Helper()
	needTools(t, "python3")
	srv := httptest.NewServer(s)
	defer srv.Close()
	home := t.TempDir()
	for name, body := range map[string]string{"pat": "standin\n", "spa-state.json": `{"template": "tpl-standin"}`} {
		mustWrite(t, filepath.Join(home, name), body)
	}
	cmd := exec.Command("python3", append([]string{"-I", k8sFile(t, "m2", "spa-bench.py")}, args...)...)
	cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home, "SPA_CYCLE_GAP=0", "SPA_EXEC_WAIT=0.2",
		"SPA_WARM_FIRST_HIT_WAIT=5", "SPA_WARM_POLL=0", "SPA_WARM_SETTLE=0", "SPA_WARM_GAP=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spa-bench.py %v: %v\n%s", args, err, out)
	}
	return string(out), home
}

// spaJSON is one key path of the phase's results file.
func spaJSON(t *testing.T, home, phase string, path ...string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(readLog(t, filepath.Join(home, "spa-"+phase+".json"))), &v); err != nil {
		t.Fatal(err)
	}
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("spa-%s.json: no %v", phase, path)
		}
		v = m[k]
	}
	return v
}

// A cluster-mode warm run: two header values per create (the router adds
// its stages after the worker's), a desc-only stage (engine), and one miss
// among the samples, whose stages (fc_load) must not count. Creation 1 is
// the first-hit probe; the samples are creations 2 to 5, 3 the miss, so the
// hits' create stages are 82, 84 and 85 ms and each hop is 3 ms.
func TestM2BenchSplitsWarmCreateTime(t *testing.T) {
	s := &m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{}, timing: func(n int) []string {
		if n == 3 {
			return []string{"create;dur=500.0, fc_load;dur=450.0"}
		}
		return []string{
			fmt.Sprintf("create;dur=%d.0, engine;desc=containerd, fc_warm;dur=40.0;desc=hit, svc_persist;dur=8.5, cluster_promote;dur=7.0", 80+n),
			fmt.Sprintf("cluster_place;dur=1.0, cluster_reserve;dur=6.0, cluster_forward;dur=%d.0", 83+n),
		}
	}}
	out, home := spaRun(t, s, "warm", "--samples", "4", "--depth", "4", "--leg", "standin")
	for _, w := range []string{
		"SPA warm stage create p50=84.0 p90=85.0 n=3\n",
		"SPA warm stage fc_warm p50=40.0 p90=40.0 n=3\n",
		"SPA warm stage svc_persist p50=8.5 p90=8.5 n=3\n",
		"SPA warm stage cluster_forward p50=87.0 p90=88.0 n=3\n",
		"SPA warm worker time p50=84.0 p90=85.0 n=3 (the create stage)\n",
		"SPA warm hop p50=3.0 p90=3.0 n=3 (cluster_forward - create)\n",
		"SPA warm cluster cost p50=17.0 p90=17.0 n=3 (cluster_place + cluster_reserve + cluster_promote + hop)\n",
		"over 3 hits of 4 (go: under 100 ms) -> PASS\n",
		", end to end: worker time p50 84.0 ms, cluster cost p50 17.0 ms (the two overlap by cluster_promote)\n",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in the bench's output:\n%s", w, out)
		}
	}
	inOrder(t, out, "SPA warm stage create ", "SPA warm stage fc_warm ", "SPA warm stage cluster_place ", "SPA warm client round trip p50=",
		"SPA warm worker time ", "SPA warm hop ", "SPA warm cluster cost ", "SPA VERDICT warm create ", "SPA INFO warm create p50 ")
	for _, not := range []string{"SPA warm stage engine", "SPA warm stage fc_load"} {
		if strings.Contains(out, not) {
			t.Errorf("%q in the bench's output (a desc-only stage, or a miss's):\n%s", not, out)
		}
	}
	if got := spaJSON(t, home, "warm", "stages", "warm", "split", "cluster", "p50_ms"); got != 17.0 {
		t.Errorf("spa-warm.json cluster p50 = %v, want 17", got)
	}
	if got := spaJSON(t, home, "warm", "stages", "warm", "stages", "svc_persist", "p90_ms"); got != 8.5 {
		t.Errorf("spa-warm.json svc_persist p90 = %v, want 8.5", got)
	}
	// The tables go to the file, not the RESULT line, which keeps the rest.
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "SPA RESULT warm ") && (strings.Contains(l, `"stages"`) || !strings.Contains(l, `"hits":3`)) {
			t.Errorf("RESULT line: %s", l)
		}
	}
}

// On a single node (kind's single mode, a host install) there is no
// cluster stage: the hop and the cluster's cost are none, and the INFO line
// says so; the worker's time is still the create stage.
func TestM2BenchSplitOnASingleNode(t *testing.T) {
	s := &m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{}, timing: func(int) []string {
		return []string{"create;dur=50.0, fc_warm;dur=40.0;desc=hit"}
	}}
	out, _ := spaRun(t, s, "warm", "--samples", "2", "--depth", "4", "--leg", "standin")
	for _, w := range []string{
		"SPA warm worker time p50=50.0 p90=50.0 n=2 (the create stage)\n",
		"SPA warm hop: none (no cluster stage: a single node)\n",
		"SPA warm cluster cost: none (no cluster stage: a single node)\n",
		", end to end: worker time p50 50.0 ms, cluster cost p50 none (a single node)\n",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in the bench's output:\n%s", w, out)
		}
	}
}

// The base phase's cold and template creates get their tables too (the
// first cold create, the image pull, is not counted), and its JSON file
// holds them.
func TestM2BenchStagesForColdAndTemplateCreates(t *testing.T) {
	s := &m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{}}
	out, home := spaRun(t, s, "base", "--samples", "2", "--cycles", "0", "--idle-cycles", "0", "--leg", "standin")
	for _, w := range []string{
		"SPA cold stage create p50=50.0 p90=50.0 n=2\n",
		"SPA cold worker time p50=50.0 p90=50.0 n=2 (the create stage)\n",
		"SPA cold cluster cost: none (no cluster stage: a single node)\n",
		"SPA template stage create p50=50.0 p90=50.0 n=2\n",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in the bench's output:\n%s", w, out)
		}
	}
	for _, set := range []string{"cold", "template"} {
		if got := spaJSON(t, home, "base", "stages", set, "stages", "create", "n"); got != 2.0 {
			t.Errorf("spa-base.json %s create n = %v, want 2", set, got)
		}
	}
	if strings.Contains(out, `"stages"`) {
		t.Errorf("the stage tables are on a SPA line:\n%s", out)
	}
}

// The hop's two edges. A create the router made itself has cluster stages
// but no cluster_forward: its hop is 0 and the cluster's cost is the three
// stages. A cluster_forward a little under create (two clocks on two
// sides) gives a hop of 0, never less.
func TestM2BenchHopEdgeCases(t *testing.T) {
	const stages = "create;dur=80.0, fc_warm;dur=40.0;desc=hit, cluster_promote;dur=7.0, cluster_place;dur=1.0, cluster_reserve;dur=6.0"
	for _, tc := range []struct {
		name, timing string
		want         []string
	}{
		{"the router made it itself", stages, []string{
			"SPA warm hop p50=0.0 p90=0.0 n=2 (cluster_forward - create)\n",
			"SPA warm cluster cost p50=14.0 p90=14.0 n=2 (",
			", end to end: worker time p50 80.0 ms, cluster cost p50 14.0 ms (the two overlap by cluster_promote)\n"}},
		{"cluster_forward under create", stages + ", cluster_forward;dur=79.5", []string{
			"SPA warm hop p50=0.0 p90=0.0 n=2 (cluster_forward - create)\n",
			"SPA warm cluster cost p50=14.0 p90=14.0 n=2 ("}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{},
				timing: func(int) []string { return []string{tc.timing} }}
			out, _ := spaRun(t, s, "warm", "--samples", "2", "--depth", "4", "--leg", "standin")
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("no %q in the bench's output:\n%s", w, out)
				}
			}
		})
	}
}

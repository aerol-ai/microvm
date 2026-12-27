// Offline tests for the local edge lab (k8s/edgelab.sh, ER15): they run the
// script with kubectl, kind, docker and git stubbed, so nothing touches a
// cluster.
//
// Runs in the normal `go test ./...` / `make test` flow (no build tag).
package safety

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// edgelabStubs puts logging stand-ins for kubectl, kind and docker on PATH
// and returns the environment and the log they write. kind lists one
// cluster, aerolvm-edgelab.
func edgelabStubs(t *testing.T) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	for name, body := range map[string]string{
		"kubectl": `echo "kubectl $*" >> "$STUB_LOG"`,
		"docker":  `echo "docker $*" >> "$STUB_LOG"`,
		"kind":    `echo "kind $*" >> "$STUB_LOG"; [ "$1 $2" = "get clusters" ] && echo aerolvm-edgelab; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := append(cleanEnviron(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+log)
	return env, log
}

// The steps move DNS records, stop cert-manager and put a wrong
// certificate in the edge's Secret: the script refuses any kubectl context
// but a local kind cluster's, before it calls kubectl or docker, whatever
// step was asked for.
func TestEdgelabRefusesNonKindContexts(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	for _, ctx := range []string{"arn:aws:eks:eu-west-1:111122223333:cluster/bank-prod", "prod", "kind-not-a-local-cluster"} {
		env, log := edgelabStubs(t)
		cmd := exec.Command("bash", script, t.TempDir(), "teardown")
		cmd.Env = append(env, "KUBECTL_CONTEXT="+ctx)
		out, err := cmd.CombinedOutput()
		if code := cmd.ProcessState.ExitCode(); err == nil || code != 2 || !strings.Contains(string(out), "refusing to run") {
			t.Errorf("context %q: exit %d, %s", ctx, code, out)
		}
		if calls := readLog(t, log); strings.Contains(calls, "kubectl") || strings.Contains(calls, "docker") {
			t.Errorf("context %q: the script ran commands before refusing:\n%s", ctx, calls)
		}
	}
	env, log := edgelabStubs(t)
	cmd := exec.Command("bash", script, t.TempDir(), "teardown")
	cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(readLog(t, log), "delete namespace edgelab") {
		t.Fatalf("a local kind cluster is refused: %v %s\n%s", err, out, readLog(t, log))
	}
}

// A run that dies in the middle of p2-1 leaves cert-manager stopped and a
// wrong certificate in the edge's Secret; one that dies in dns-wrong
// leaves the records off the edge. The EXIT trap puts all of it back.
func TestEdgelabExitPutsBackWhatAStepBroke(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	env, log := edgelabStubs(t)
	sd := t.TempDir()
	saved := filepath.Join(sd, "saved.b64")
	if err := os.WriteFile(saved, []byte("UEVCQkxF"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Sourced with a state dir and no step: the functions and the trap
	// exist, nothing runs. Then play a run that dies in both steps.
	cmd := exec.Command("bash", "-c", `source "$0" "$1"; p21_saved="$2"; zone_moved=fulldomain.auth.example; exit 3`, script, sd, saved)
	cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
	if out, err := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != 3 {
		t.Fatalf("exit %d (%v): %s", cmd.ProcessState.ExitCode(), err, out)
	}
	calls := readLog(t, log)
	for _, want := range []string{
		"patch secret aerolvm-edge-tls --type=merge --patch-file",
		"-n cert-manager scale deploy cert-manager --replicas=1",
		"-n edgelab create configmap edge-dns",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("the exit trap did not run %q; calls:\n%s", want, calls)
		}
	}
	if b, err := os.ReadFile(filepath.Join(sd, "dns", "db")); err != nil || !strings.Contains(string(b), "CNAME fulldomain.auth.example.") {
		t.Errorf("the zone put back lost the challenge record: %v\n%s", err, b)
	}

	// A run that ended cleanly leaves nothing to put back.
	env, log = edgelabStubs(t)
	cmd = exec.Command("bash", "-c", `source "$0" "$1"; exit 0`, script, t.TempDir())
	cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if calls := readLog(t, log); strings.Contains(calls, "kubectl") {
		t.Errorf("a clean exit still put things back:\n%s", calls)
	}
}

// Setup sets worker.diskFloorRatio 0, which only a new worker pod reads:
// workers_floor0 decommissions each worker still on another floor, and is
// true only once none is left and enough workers with floor 0 are Ready.
func TestEdgelabWorkersFloor0(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	for _, tc := range []struct {
		name, pods string
		want       int
		ok         bool
		annotated  []string
	}{
		{"the workers k8s-dev.sh made", "w-a 0.20 true\nw-b 0.20 true\n", 2, false, []string{"w-a", "w-b"}},
		{"one replaced, one left", "w-b 0.20 true\nw-c 0 true\n", 2, false, []string{"w-b"}},
		{"a new worker not Ready yet", "w-c 0 true\nw-d 0 false\n", 2, false, nil},
		{"one fewer than before", "w-c 0 true\n", 2, false, nil},
		{"all replaced and Ready", "w-c 0 true\nw-d 0 true\n", 2, true, nil},
		{"a pod with no floor set", "w-a  true\nw-c 0 true\n", 1, false, []string{"w-a"}},
		// The operator starts the new pod before the old one leaves: enough
		// Ready floor-0 workers, but a stale one is still there.
		{"old pod still there", "w-a 0.20 true\nw-c 0 true\nw-d 0 true\n", 2, false, []string{"w-a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls.log")
			pods := filepath.Join(dir, "pods")
			if err := os.WriteFile(pods, []byte(tc.pods), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, body := range map[string]string{
				"kubectl": `echo "kubectl $*" >> "$STUB_LOG"; case "$*" in *"get pods -A -l app.kubernetes.io/component=worker"*) cat "$PODS" ;; esac`,
				"kind":    `[ "$1 $2" = "get clusters" ] && echo aerolvm-edgelab; exit 0`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; workers_floor0 "$2"`, script, t.TempDir(), strconv.Itoa(tc.want))
			cmd.Env = append(cleanEnviron(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"STUB_LOG="+log, "PODS="+pods, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
			out, err := cmd.CombinedOutput()
			if got := err == nil; got != tc.ok {
				t.Errorf("workers_floor0 %d = %v, want %v: %s", tc.want, got, tc.ok, out)
			}
			var annotated []string
			for _, line := range strings.Split(readLog(t, log), "\n") {
				if f := strings.Fields(line); strings.Contains(line, " annotate aerolnode ") && len(f) > 7 {
					if !strings.Contains(line, "-n aerolvm-system") || !strings.Contains(line, "aerolvm.io/decommission=true") {
						t.Errorf("annotate call: %s", line)
					}
					annotated = append(annotated, f[7])
				}
			}
			if strings.Join(annotated, " ") != strings.Join(tc.annotated, " ") {
				t.Errorf("decommissioned %v, want %v", annotated, tc.annotated)
			}
		})
	}
}

// slogLine is one line as sandboxd logs it (pkg/daemon log_level.go: slog's
// text handler), so the lab's patterns meet the real quoting.
func slogLine(level slog.Level, msg string, args ...any) string {
	var b strings.Builder
	slog.New(slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelDebug})).Log(context.Background(), level, msg, args...)
	return b.String()
}

// The lines a gateway's sandboxd logs about ingress proxy routing, with the
// messages and keys of internal/service/ingress_routing.go and
// pkg/daemon/ingress_routing_wiring.go (TestEdgelabRoutingLinesMatchTheDaemon
// keeps them in step).
var (
	routingEngaged = slogLine(slog.LevelInfo, "ingress proxy routing engaged", "route_dns_addr", "127.0.0.1:53053",
		"route_dns_link_addr", "", "ingress_index", true, "ingress_dial", "aerolvm_route", "redirect_port", 0)
	routingCommitted = slogLine(slog.LevelInfo, "ingress proxy routing committed", "caddy_entries_removed", 0,
		"route_lookup", "aerolvm_route", "ingress_dial", "aerolvm_route")
	// The refusal #1997 reported, on kind: the system-resolver probe timed
	// out on kube-dns.
	routingRefused = slogLine(slog.LevelError, "ingress proxy routing refused; keeping per-sandbox Caddy routes",
		"error", "route responder probe _aerolvm-route-probe.rt.internal: lookup _aerolvm-route-probe.rt.internal. on 10.96.0.10:53: dial udp 10.96.0.10:53: i/o timeout")
	otherLine = slogLine(slog.LevelInfo, "api listening", "addr", ":21212")
)

func TestEdgelabRoutingState(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	for _, tc := range []struct{ name, log, want string }{
		{"engaged with the handler, then committed", otherLine + routingEngaged + otherLine + routingCommitted, "committed"},
		{"refused on kube-dns, as #1997 reported", otherLine + routingRefused, "refused"},
		{"routing off: the env is false, and nothing is logged", otherLine + otherLine, "no ingress proxy routing line"},
		{"an empty log", "", "no ingress proxy routing line"},
		{"engaged, never committed", routingEngaged, "engaged"},
		{"engaged through the system resolver",
			slogLine(slog.LevelInfo, "ingress proxy routing engaged", "ingress_index", true, "ingress_dial", "system_resolver", "redirect_port", 0) +
				slogLine(slog.LevelInfo, "ingress proxy routing committed", "caddy_entries_removed", 0, "route_lookup", "aerolvm_route", "ingress_dial", "system_resolver"),
			"engaged without the index or the aerolvm_route handler"},
		{"engaged with no ingress index",
			slogLine(slog.LevelInfo, "ingress proxy routing engaged", "ingress_index", false, "ingress_dial", "none", "redirect_port", 0) + routingCommitted,
			"engaged without the index or the aerolvm_route handler"},
		// Both are needed, ingress_index=true and the aerolvm_route
		// handler: the handler alone does not count.
		{"engaged with the aerolvm_route handler but no ingress index",
			slogLine(slog.LevelInfo, "ingress proxy routing engaged", "ingress_index", false, "ingress_dial", "aerolvm_route", "redirect_port", 0) + routingCommitted,
			"engaged without the index or the aerolvm_route handler"},
		{"committed with the owner route's stock lookup",
			routingEngaged + slogLine(slog.LevelInfo, "ingress proxy routing committed", "caddy_entries_removed", 0, "route_lookup", "a", "ingress_dial", "aerolvm_route"),
			"committed without the aerolvm_route handler"},
		{"committed with Caddy's stock lookup (a Caddy without the plugin)",
			routingEngaged + slogLine(slog.LevelWarn, "ingress proxy routing committed with Caddy's stock lookup; install the release Caddy for the aerolvm_route plugin",
				"caddy_entries_removed", 0, "route_lookup", "a", "ingress_dial", "aerolvm_route"),
			"committed with Caddy stock lookup"},
		{"the commit failed (iptables without root, #2052's kind run)",
			routingEngaged + slogLine(slog.LevelError, "ingress proxy routing commit failed; rolling back to per-sandbox Caddy routes", "error", "iptables: Permission denied (you must be root)") +
				slogLine(slog.LevelError, "ingress proxy routing rollback after a failed commit failed; will retry next boot", "error", "x"),
			"commit failed, rolled back"},
		{"turned off since the last boot",
			routingEngaged + routingCommitted + slogLine(slog.LevelInfo, "ingress proxy routing turned off since the last boot; rolling back to per-sandbox Caddy routes") +
				slogLine(slog.LevelInfo, "ingress proxy routing rolled back to per-sandbox Caddy routes"),
			"rolled back"},
		{"an earlier boot refused, the last one committed", routingRefused + otherLine + routingEngaged + routingCommitted, "committed"},
		{"an earlier boot committed, the last one refused", routingEngaged + routingCommitted + otherLine + routingRefused, "refused"},
		{"a warning in between does not count",
			routingEngaged + slogLine(slog.LevelWarn, "ingress proxy routing: first index snapshot not in yet; on-miss reads cover new hosts meanwhile") + routingCommitted,
			"committed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := edgelabStubs(t)
			logFile := filepath.Join(t.TempDir(), "agent.log")
			if err := os.WriteFile(logFile, []byte(tc.log), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; routing_state "$2"`, script, t.TempDir(), logFile)
			cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Errorf("routing_state = %q, want %q\nlog:\n%s", got, tc.want, tc.log)
			}
		})
	}
}

// The lab reads sandboxd's own log lines: a renamed message or key would
// turn every gateway's check to FAIL on a cluster that routes fine, or,
// for the refusal lines, let one through.
func TestEdgelabRoutingLinesMatchTheDaemon(t *testing.T) {
	src := readRepoFile(t, "internal", "service", "ingress_routing.go") + readRepoFile(t, "pkg", "daemon", "ingress_routing_wiring.go")
	for _, want := range []string{
		`s.logger.Info("ingress proxy routing engaged",`,
		`"ingress_index", r.Ingress != nil, "ingress_dial", r.ingressDial(),`,
		`s.logger.Info("ingress proxy routing committed", "caddy_entries_removed", removed, "route_lookup", caddyRouteLookup, "ingress_dial", r.ingressDial())`,
		`const caddyRouteLookup = "aerolvm_route"`,
		"case r.l4Route:\n\t\treturn caddyRouteLookup",
		`s.logger.Warn("ingress proxy routing committed with Caddy's stock lookup;`,
		`"ingress proxy routing refused; keeping per-sandbox Caddy routes"`,
		`"ingress proxy routing commit failed; rolling back to per-sandbox Caddy routes"`,
		`"ingress proxy routing turned off since the last boot; rolling back to per-sandbox Caddy routes"`,
		`s.logger.Info("ingress proxy routing rolled back to per-sandbox Caddy routes")`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("sandboxd no longer logs %q: change routing_state in k8s/edgelab.sh with it", want)
		}
	}
	if got := strings.Count(src, `logger.Info("ingress proxy routing engaged"`); got != 1 {
		t.Errorf("%d engaged lines, want 1", got)
	}
}

// routingStubs is edgelabStubs with a kubectl that lists the gateway pods
// in $GATEWAYS (or, from the second read on, $GATEWAYS_LATER when set),
// writing a line to $STUB_LOG.reads for each read. It prints $LOGS/<pod> as
// a pod's agent log (an error when there is none), and gives $WANT and
// $ZONES as the AerolCluster's gateways.minReplicas and zones (WANT is the
// number of gateways, unless a test sets it).
func routingStubs(t *testing.T, gateways string, logs map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	if err := os.Mkdir(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for pod, body := range logs {
		if err := os.WriteFile(filepath.Join(logDir, pod), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"kubectl": `echo "kubectl $*" >> "$STUB_LOG"
case "$*" in
  *"get pods -l app.kubernetes.io/component=gateway --field-selector=status.phase=Running"*)
    if [ -n "${GATEWAYS_LATER:-}" ] && [ -s "$STUB_LOG.reads" ]; then printf '%s' "$GATEWAYS_LATER"; else printf '%s' "$GATEWAYS"; fi
    echo read >> "$STUB_LOG.reads" ;;
  *" get aerolcluster aerolvm -o jsonpath={.spec.gateways.minReplicas}|{.spec.zones[*]}")
    [ -n "${AEROLCLUSTER_FAILS:-}" ] && { echo "Error from server (NotFound): aerolclusters.aerolvm.io \"aerolvm\" not found" >&2; exit 1; }
    printf '%s|%s' "$WANT" "${ZONES:-}" ;;
  *" logs "*" -c agent"*)
    next=""
    for a; do
      if [ -n "$next" ]; then cat "$LOGS/$a" 2>/dev/null && exit 0; echo "Error from server (NotFound): pods \"$a\" not found"; exit 1; fi
      [ "$a" = logs ] && next=1
    done ;;
esac`,
		"kind": `[ "$1 $2" = "get clusters" ] && echo aerolvm-edgelab; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return append(cleanEnviron(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+filepath.Join(dir, "calls.log"), "GATEWAYS="+gateways, "LOGS="+logDir, "KUBECTL_CONTEXT=kind-aerolvm-edgelab",
		"WANT="+strconv.Itoa(len(strings.Fields(gateways))))
}

// gateway-routing-engaged passes only when every running gateway's log
// ends on committed, and names each gateway's state. A gateway with the
// chart's routing env off logs no routing line at all: that is a FAIL, not
// a pass by silence. Only Running pods are read, so fewer of them than the
// AerolCluster keeps (gateways.minReplicas, and one per zone, as the
// operator counts) is a FAIL too, after up to 2 minutes of reading again:
// a gateway stuck in Pending must not pass by being left out, and one
// still starting gets the time to come up.
func TestEdgelabRoutingEngaged(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	ok := otherLine + routingEngaged + routingCommitted
	stock := routingEngaged + slogLine(slog.LevelWarn, "ingress proxy routing committed with Caddy's stock lookup; install the release Caddy for the aerolvm_route plugin",
		"caddy_entries_removed", 0, "route_lookup", "a", "ingress_dial", "aerolvm_route")
	for _, tc := range []struct {
		name, gateways string
		logs           map[string]string
		pass           bool
		want           string
		env            []string
		reads          string // how many times the gateways were listed: "1", "2", "many" (more than 2); "" skips the check
	}{
		{"every gateway committed", "gw-a gw-b gw-c", map[string]string{"gw-a": ok, "gw-b": ok, "gw-c": ok}, true,
			"gw-a: committed; gw-b: committed; gw-c: committed;", nil, "1"},
		{"routing env off on one gateway", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": otherLine}, false,
			"gw-a: committed; gw-b: no ingress proxy routing line;", nil, ""},
		{"refused on kube-dns, as #1997 reported", "gw-a gw-b", map[string]string{"gw-a": routingRefused, "gw-b": ok}, false,
			"gw-a: refused; gw-b: committed;", nil, ""},
		{"a log kubectl cannot read", "gw-a gw-b", map[string]string{"gw-a": ok}, false, "gw-b: no ingress proxy routing line;", nil, ""},
		{"no gateway runs", "", nil, false, "no gateway pod runs", nil, "1"},
		{"one gateway committed with Caddy's stock lookup", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": stock}, false,
			"gw-a: committed; gw-b: committed with Caddy stock lookup;", nil, ""},
		{"two of three gateways run, after 2 minutes of reading again", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": ok}, false,
			"gw-a: committed; gw-b: committed; 2 of 3 gateway pods run;", []string{"WANT=3"}, "many"},
		{"a third gateway comes up while it reads again", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": ok, "gw-c": ok}, true,
			"gw-a: committed; gw-b: committed; gw-c: committed;", []string{"WANT=3", "GATEWAYS_LATER=gw-a gw-b gw-c"}, "2"},
		{"more gateways run than the minimum", "gw-a gw-b gw-c", map[string]string{"gw-a": ok, "gw-b": ok, "gw-c": ok}, true,
			"gw-a: committed; gw-b: committed; gw-c: committed;", []string{"WANT=2"}, "1"},
		// The operator keeps one gateway per zone even above minReplicas
		// (wantedGateways).
		{"three zones need three gateways, though the minimum is two", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": ok}, false,
			"2 of 3 gateway pods run;", []string{"WANT=2", "ZONES=zone-a zone-b zone-c"}, "many"},
		{"fewer zones than the minimum: the minimum counts", "gw-a gw-b gw-c", map[string]string{"gw-a": ok, "gw-b": ok, "gw-c": ok}, true,
			"gw-c: committed;", []string{"WANT=3", "ZONES=zone-a"}, "1"},
		{"minReplicas unset: one per zone counts", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": ok}, false,
			"2 of 3 gateway pods run;", []string{"WANT=", "ZONES=zone-a zone-b zone-c"}, "many"},
		{"a minimum that is not a number", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": ok}, false,
			"the AerolCluster's gateway count (gateways.minReplicas, zones) could not be read;", []string{"WANT=two"}, "1"},
		{"the AerolCluster cannot be read", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": ok}, false,
			"the AerolCluster's gateway count (gateways.minReplicas, zones) could not be read;", []string{"AEROLCLUSTER_FAILS=1"}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			// A sleep moves the script's clock on instead of waiting, so
			// the 2 minutes of reading again cost no real time.
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; sleep() { SECONDS=$((SECONDS + $1)); }; routing_engaged; echo "failed=$failed"`, script, sd)
			env := routingStubs(t, tc.gateways, tc.logs)
			cmd.Env = append(env, tc.env...)
			defer func() {
				if tc.reads == "" {
					return
				}
				var stubLog string
				for _, kv := range env {
					if v, ok := strings.CutPrefix(kv, "STUB_LOG="); ok {
						stubLog = v
					}
				}
				got := strings.Count(readLog(t, stubLog+".reads"), "read\n")
				if (tc.reads == "many" && got <= 2) || (tc.reads != "many" && strconv.Itoa(got) != tc.reads) {
					t.Errorf("listed the gateways %d times, want %s", got, tc.reads)
				}
			}()
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			report := readLog(t, filepath.Join(sd, "edgelab.txt"))
			verdict, failed := "FAIL", "failed=1"
			if tc.pass {
				verdict, failed = "PASS", "failed=0"
			}
			if !strings.HasPrefix(report, verdict+" gateway-routing-engaged: ") || !strings.Contains(report, tc.want) {
				t.Errorf("report:\n%s\nwant %s naming %q", report, verdict, tc.want)
			}
			if !strings.Contains(string(out), failed) {
				t.Errorf("output %s, want %s", out, failed)
			}
		})
	}
}

// link_verdict is the per-gateway rule of gateway-routing-link. A gateway on
// per-sandbox routes answers the link too, so the answer alone proves
// nothing: the handler's lookups must rise and the config must not name
// the sandbox.
func TestEdgelabLinkVerdict(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	const id = "sb-7f3a9c"
	static := `{"apps":{"layer4":{"servers":{"tls-mux":{"routes":[{"@id":"sandbox-sni-route","handle":[{"handler":"aerolvm_route"},{"handler":"proxy"}]}]}}}}}`
	perSandbox := `{"apps":{"http":{"servers":{"srv0":{"routes":[{"@id":"sandbox-` + id + `-8080","match":[{"host":["8080-` + id + `.aerolvm.test"]}]}]}}}}}`
	for _, tc := range []struct {
		name, answer, before, after, config string
		want                                []string
	}{
		{"through the handler, no route of its own", "200 edgelab-routing", "3", "4", static, nil},
		{"per-sandbox routes (routing off): the link answers, with no lookup and a route of its own",
			"200 edgelab-routing", "3", "3", static + perSandbox, []string{"did no lookup (3 -> 3)", "names the sandbox"}},
		{"through a port-forward: the loopback route answers 421", "421 Misdirected Request", "3", "3", static,
			[]string{`the link answered "421 Misdirected Request"`, "did no lookup"}},
		{"no answer", "000 TimeoutError: timed out", "0", "1", static, []string{`the link answered "000 TimeoutError`}},
		// A 200 is not enough: it must be the sandbox's own page.
		{"another page answers 200", "200 <html>Welcome to nginx!</html>", "3", "4", static,
			[]string{`the link answered "200 <html>Welcome to nginx!</html>"`}},
		{"an edge without the handler has no counters", "200 edgelab-routing", "", "", static, []string{"no aerolvm_route lookup count (none -> none)"}},
		{"the config could not be read", "200 edgelab-routing", "0", "1", "", []string{"could not be read"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := edgelabStubs(t)
			config := filepath.Join(t.TempDir(), "caddy.json")
			if err := os.WriteFile(config, []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; link_verdict "$2" "$3" "$4" "$5" "$6"`, script, t.TempDir(),
				tc.answer, tc.before, tc.after, config, id)
			cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			got := string(out)
			if len(tc.want) == 0 && got != "" {
				t.Errorf("link_verdict = %q, want nothing", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("link_verdict = %q, want it to say %q", got, w)
				}
			}
		})
	}
}

// lookups reads the aerolvm_route handler's lookup count from its status
// JSON (caddymod L4AdminPath), not the hits or entries next to it.
func TestEdgelabLookups(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	for _, tc := range []struct{ name, status, want string }{
		{"the handler's status", `{"entries":1,"hits":9,"lookups":2,"misses":7}`, "2"},
		{"lookups first", `{"lookups":12,"hits":3}`, "12"},
		{"no lookups field", `{"entries":1,"hits":9}`, ""},
		{"no answer", ``, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := edgelabStubs(t)
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; lookups "$2"`, script, t.TempDir(), tc.status)
			cmd.Env = append(env, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Errorf("lookups(%s) = %q, want %q", tc.status, got, tc.want)
			}
		})
	}
}

// routingLinkStubs is edgelabStubs with a kubectl for routing_link. The
// fetcher pod runs. Its API calls make sandbox sb-link, expose port 8080
// at 8080-sb-link.aerolvm.test, and delete it (written to $STATE/deleted).
// Its fetches (written to $STATE/fetched as "<host> <address>") answer
// 200 edgelab-routing only at a gateway pod's address, $STATE/ip-<pod>,
// and add one to that pod's lookup count, $STATE/lookups-<pod>, which the
// pod's edge reports on /aerolvm/l4-route. Its edge's config is $CONFIG.
// The AerolCluster's gateways.minReplicas and zones are $WANT and $ZONES.
// The gateway pods are $GATEWAYS, or, from the second read on (each read
// is a line in $STATE/reads), $GATEWAYS_LATER when it is set.
func routingLinkStubs(t *testing.T, gateways string, ips map[string]string, counts map[string]int) ([]string, string) {
	t.Helper()
	dir, state := t.TempDir(), t.TempDir()
	for pod, ip := range ips {
		if err := os.WriteFile(filepath.Join(state, "ip-"+pod), []byte(ip), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for pod, n := range counts {
		if err := os.WriteFile(filepath.Join(state, "lookups-"+pod), []byte(strconv.Itoa(n)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"kubectl": `echo "kubectl $*" >> "$STUB_LOG"
[ "$1" = --context ] && shift 2
[ "$1" = -n ] && shift 2
case "$1 $2" in
"get pod")
  case "$3 $5" in
  "edgelab-fetch jsonpath={.status.phase}") echo Running ;;
  *" jsonpath={.status.podIP}") cat "$STATE/ip-$3" 2>/dev/null ;;
  esac ;;
"get pods")
  if [ -n "${GATEWAYS_LATER:-}" ] && [ -s "$STATE/reads" ]; then printf '%s' "$GATEWAYS_LATER"; else printf '%s' "$GATEWAYS"; fi
  echo read >> "$STATE/reads" ;;
"get aerolcluster") printf '%s|%s' "$WANT" "${ZONES:-}" ;;
"exec edgelab-fetch")
  shift 7
  case "$1" in
  POST)
    case "$2" in
    /sandboxes) echo '201 {"id": "sb-link"}' ;;
    /sandboxes/sb-link/ports/8080) echo '200 {"public_url": "https://8080-sb-link.aerolvm.test"}' ;;
    *) echo '404 {}' ;;
    esac ;;
  DELETE) echo "$2" >> "$STATE/deleted"; echo '204 ' ;;
  *)
    echo "$1 $2" >> "$STATE/fetched"
    for g in $GATEWAYS ${GATEWAYS_LATER:-}; do
      if [ -s "$STATE/ip-$g" ] && [ "$(cat "$STATE/ip-$g")" = "$2" ]; then
        echo $(($(cat "$STATE/lookups-$g") + 1)) > "$STATE/lookups-$g"
        echo '200 edgelab-routing'
        exit 0
      fi
    done
    echo "000 ConnectionRefusedError: nothing listens at $2" ;;
  esac ;;
"exec "*)
  pod="$2"
  shift 8
  case "$1" in
  /aerolvm/l4-route) printf '{"entries":1,"hits":9,"lookups":%s,"misses":0}' "$(cat "$STATE/lookups-$pod")" ;;
  /config/) printf '%s' "$CONFIG" ;;
  esac ;;
esac
exit 0`,
		"kind": `[ "$1 $2" = "get clusters" ] && echo aerolvm-edgelab; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	config := `{"apps":{"layer4":{"servers":{"tls-mux":{"routes":[{"@id":"sandbox-sni-route","handle":[{"handler":"aerolvm_route"},{"handler":"proxy"}]}]}}}}}`
	return append(cleanEnviron(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+filepath.Join(dir, "calls.log"), "STATE="+state, "GATEWAYS="+gateways, "CONFIG="+config,
		"KUBECTL_CONTEXT=kind-aerolvm-edgelab", "WANT="+strconv.Itoa(len(strings.Fields(gateways)))), state
}

// gateway-routing-link fetches the link at each gateway pod's own address
// and reads that pod's own lookup count before and after: two gateways
// with different addresses and counts must each show their own. With no
// gateway, or fewer than the AerolCluster wants after 2 minutes of reading
// again, it fails, and the sandbox goes either way.
func TestEdgelabRoutingLink(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	const host = "8080-sb-link.aerolvm.test"
	two := map[string]string{"gw-a": "10.244.1.5", "gw-b": "10.244.2.7"}
	three := map[string]string{"gw-a": "10.244.1.5", "gw-b": "10.244.2.7", "gw-c": "10.244.3.9"}
	counts := map[string]int{"gw-a": 3, "gw-b": 40, "gw-c": 7}
	for _, tc := range []struct {
		name, gateways string
		ips            map[string]string
		env            []string
		pass           bool
		want           []string // each in the report line
		fetched        string   // "<host> <address>" lines, in order; "" skips the check
	}{
		{name: "two gateways, each fetched at its own address and read for its own count", gateways: "gw-a gw-b", ips: two, pass: true,
			want: []string{
				"gw-a at 10.244.1.5: 200 edgelab-routing, lookups 3 -> 4, no route of its own;",
				"gw-b at 10.244.2.7: 200 edgelab-routing, lookups 40 -> 41, no route of its own;",
			},
			fetched: host + " 10.244.1.5\n" + host + " 10.244.2.7\n"},
		{name: "a gateway with no address fails, the other passes", gateways: "gw-a gw-b", ips: map[string]string{"gw-a": "10.244.1.5"},
			want: []string{
				"gw-a at 10.244.1.5: 200 edgelab-routing, lookups 3 -> 4, no route of its own;",
				`gw-b at no address: the link answered "000 ConnectionRefusedError: nothing listens at none"; the aerolvm_route handler did no lookup (40 -> 40);`,
			}},
		{name: "no gateway runs", gateways: "", want: []string{" no gateway pod runs"}, fetched: ""},
		{name: "two of three gateways run", gateways: "gw-a gw-b", ips: two, env: []string{"WANT=3"},
			want: []string{"lookups 40 -> 41, no route of its own; 2 of 3 gateway pods run;"}},
		{name: "three zones need three gateways, though the minimum is two", gateways: "gw-a gw-b", ips: two,
			env:  []string{"WANT=2", "ZONES=zone-a zone-b zone-c"},
			want: []string{"lookups 40 -> 41, no route of its own; 2 of 3 gateway pods run;"}},
		{name: "a third gateway comes up while it reads again", gateways: "gw-a gw-b", ips: three, pass: true,
			env:     []string{"WANT=3", "GATEWAYS_LATER=gw-a gw-b gw-c"},
			want:    []string{"gw-c at 10.244.3.9: 200 edgelab-routing, lookups 7 -> 8, no route of its own;"},
			fetched: host + " 10.244.1.5\n" + host + " 10.244.2.7\n" + host + " 10.244.3.9\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			env, state := routingLinkStubs(t, tc.gateways, tc.ips, counts)
			// A sleep moves the script's clock on instead of waiting, so
			// a gateway that never answers costs no real time.
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; sleep() { SECONDS=$((SECONDS + $1)); }; routing_link; echo "failed=$failed"`, script, sd)
			cmd.Env = append(env, tc.env...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			report := readLog(t, filepath.Join(sd, "edgelab.txt"))
			verdict, failed := "FAIL", "failed=1"
			if tc.pass {
				verdict, failed = "PASS", "failed=0"
			}
			if !strings.HasPrefix(report, verdict+" gateway-routing-link: sandbox sb-link's link "+host+" answers") {
				t.Errorf("report:\n%s\nwant %s for sandbox sb-link", report, verdict)
			}
			for _, w := range tc.want {
				if !strings.Contains(report, w) {
					t.Errorf("report:\n%s\nwant it to say %q", report, w)
				}
			}
			if !strings.Contains(string(out), failed) {
				t.Errorf("output %s, want %s", out, failed)
			}
			if tc.fetched != "" || tc.gateways == "" {
				got, _ := os.ReadFile(filepath.Join(state, "fetched"))
				if string(got) != tc.fetched {
					t.Errorf("fetched %q, want %q", got, tc.fetched)
				}
			}
			if got, _ := os.ReadFile(filepath.Join(state, "deleted")); string(got) != "/sandboxes/sb-link\n" {
				t.Errorf("deleted %q, want the link's sandbox once", got)
			}
		})
	}
}

// The routing checks run in `run`, and alone as `routing`; the fetcher
// pod's image is loaded before the pod that names it with imagePullPolicy
// Never, so the node never pulls it.
func TestEdgelabRunChecksGatewayRouting(t *testing.T) {
	src := readRepoFile(t, "integration-tests", "k8s", "edgelab.sh")
	// shellFunc is the body of a top-level shell function, up to its
	// closing brace.
	shellFunc := func(name string) string {
		_, rest, ok := strings.Cut(src, "\n"+name+"() {\n")
		if !ok {
			t.Fatalf("edgelab.sh has no %s", name)
		}
		body, _, ok := strings.Cut(rest, "\n}\n")
		if !ok {
			t.Fatalf("edgelab.sh's %s does not end", name)
		}
		return body
	}
	if !strings.Contains(shellFunc("step_run"), "\n  step_routing\n") {
		t.Error("step_run does not call step_routing")
	}
	if !strings.Contains(src, "    routing)\n      step_routing\n") {
		t.Error("edgelab.sh has no routing step")
	}
	for _, want := range []string{"\nstep_routing() {\n", "\n  routing_engaged\n", "\n  routing_link\n"} {
		if !strings.Contains(src, want) {
			t.Errorf("edgelab.sh lacks %q", want)
		}
	}
	body := shellFunc("fetcher_up")
	load := strings.Index(body, `"$ROOT/scripts/kind-load-image.sh" "$kind_cluster" "$python_image" || return 1`)
	apply := strings.Index(body, `"$L/fetch.yaml"`)
	if load < 0 || apply < 0 || load > apply {
		t.Errorf("fetcher_up must load $python_image with scripts/kind-load-image.sh before it applies fetch.yaml:\n%s", body)
	}
	pod := readRepoFile(t, "integration-tests", "k8s", "edgelab", "fetch.yaml")
	if !strings.Contains(pod, "image: @PYTHON_IMAGE@\n      imagePullPolicy: Never\n") {
		t.Error("fetch.yaml's pod may pull its image")
	}
	// It calls no Kubernetes API, so it holds no service account token.
	if !strings.Contains(pod, "\nspec:\n  restartPolicy: Never\n") || !strings.Contains(pod, "\n  automountServiceAccountToken: false\n") {
		t.Error("fetch.yaml's pod mounts a service account token")
	}
}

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
// in $GATEWAYS and prints $LOGS/<pod> as a pod's agent log (an error when
// there is none).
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
  *"get pods -l app.kubernetes.io/component=gateway --field-selector=status.phase=Running"*) printf '%s' "$GATEWAYS" ;;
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
		"STUB_LOG="+filepath.Join(dir, "calls.log"), "GATEWAYS="+gateways, "LOGS="+logDir, "KUBECTL_CONTEXT=kind-aerolvm-edgelab")
}

// gateway-routing-engaged passes only when every running gateway's log
// ends on committed, and names each gateway's state. A gateway with the
// chart's routing env off logs no routing line at all: that is a FAIL, not
// a pass by silence.
func TestEdgelabRoutingEngaged(t *testing.T) {
	script := filepath.Join(integrationDir(t), "k8s", "edgelab.sh")
	ok := otherLine + routingEngaged + routingCommitted
	for _, tc := range []struct {
		name, gateways string
		logs           map[string]string
		pass           bool
		want           string
	}{
		{"every gateway committed", "gw-a gw-b gw-c", map[string]string{"gw-a": ok, "gw-b": ok, "gw-c": ok}, true,
			"gw-a: committed; gw-b: committed; gw-c: committed;"},
		{"routing env off on one gateway", "gw-a gw-b", map[string]string{"gw-a": ok, "gw-b": otherLine}, false,
			"gw-a: committed; gw-b: no ingress proxy routing line;"},
		{"refused on kube-dns, as #1997 reported", "gw-a gw-b", map[string]string{"gw-a": routingRefused, "gw-b": ok}, false,
			"gw-a: refused; gw-b: committed;"},
		{"a log kubectl cannot read", "gw-a gw-b", map[string]string{"gw-a": ok}, false, "gw-b: no ingress proxy routing line;"},
		{"no gateway runs", "", nil, false, "no gateway pod runs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd := t.TempDir()
			cmd := exec.Command("bash", "-c", `source "$0" "$1"; routing_engaged; echo "failed=$failed"`, script, sd)
			cmd.Env = routingStubs(t, tc.gateways, tc.logs)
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
}

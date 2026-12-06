package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The cross-worker gateway probe (pod mode, cluster mode): a hardening
// check that a sandbox pod reaches its own worker's egress gateway and no
// other worker's. k8sGatewayPolicies reads the policy objects; this one
// tries the network, because what a network plugin enforces can differ
// from what the objects say (AWS documents cases where a policy reaches
// pods it does not select), and only the network shows it.
//
// It follows the live kit's rule (integration-tests/k8s/podmode-cluster.sh,
// probe_line): a port passes only when the connect itself times out; any
// answer, a refusal included, means the packets reached the other worker's
// pod, and fails. A probe that did not run proves nothing and is "not
// proven", never a pass. A timeout counts only when the other worker ran a
// sandbox pod, selected by its gateway policy's labels and not parked,
// both before and after the probe: with none, its policy selected nothing,
// and the drop is the default. So does its own gateway answering: if it
// does not, every timeout may be the probe's own network, not the walls.
//
// It costs one probe sandbox and two reads of the sandbox pods; the tries
// run at the same time in the sandbox, so the whole probe takes about one
// DNS timeout (5 s, k8sCrossTryBound at most). At most k8sCrossMaxWorkers
// workers are tried, those that run a sandbox first.

const (
	k8sRuleCrossGateway = "in pod mode, a sandbox reaches its own worker's egress gateway and no other worker's"

	// k8sCrossConnectTimeout is how long, in seconds, nc waits for one
	// connect, as the other probe does. A try that took this long without
	// an answer timed out.
	k8sCrossConnectTimeout = 3
	// k8sCrossTryBound stops any one try (with the sandbox's timeout, when
	// it has one), so an nc that does not apply -w to the connect cannot
	// hold verify up. A try stopped this way timed out.
	k8sCrossTryBound = 8
	// k8sCrossMaxWorkers bounds the workers tried, so verify stays quick on
	// a large cell.
	k8sCrossMaxWorkers = 9
	// k8sCrossMarker starts the probe's command (a no-op), so a reader of
	// the commands can tell this probe from the address probe.
	k8sCrossMarker = "aerolvm-cross-gateway"
	// The labels of sandbox pods (kubepod): the component, and the warm
	// pool's parked pods, which are no sandbox.
	k8sWarmPoolLabel = "aerolvm.io/warm-pool"
)

// k8sGatewayPort is one port a worker's egress gateway serves (its egress
// container's ports: the proxy and the DNS, over UDP and TCP).
type k8sGatewayPort struct {
	port  int
	proto string // "tcp" or "udp"
}

func (p k8sGatewayPort) String() string { return fmt.Sprintf("%d/%s", p.port, p.proto) }

// k8sGatewayPorts are the ports of the worker pod's egress container.
func (p k8sPod) k8sGatewayPorts() []k8sGatewayPort {
	var out []k8sGatewayPort
	for _, c := range p.Spec.Containers {
		if c.Name != "egress" {
			continue
		}
		for _, port := range c.Ports {
			out = append(out, k8sGatewayPort{port: port.ContainerPort, proto: strings.ToLower(cmp.Or(port.Protocol, "tcp"))})
		}
	}
	return out
}

// k8sCrossTry is one try's outcome.
type k8sCrossTry int

const (
	k8sTryNotRun k8sCrossTry = iota
	k8sTryTimedOut
	k8sTryAnswered
)

// k8sSandboxPodsByWorker counts, for each worker that has a gateway
// policy, the sandbox pods that policy selects: running, not being removed,
// not parked in a warm pool. One read of the sandbox namespace.
func k8sSandboxPodsByWorker(ctx context.Context, env k8sEnv, ns string, selectors map[string]*k8sLabelSelector) (map[string]int, error) {
	raw, err := env.kubectl(ctx, "get", "pods", "-n", ns, "-l", k8sComponent+"=sandbox", "-o", "json")
	if err != nil {
		return nil, err
	}
	var list k8sPodList
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("kubectl output: %w", err)
	}
	out := map[string]int{}
	for _, p := range list.Items {
		if p.Status.Phase != "Running" || p.Metadata.DeletionTimestamp != "" || p.Metadata.Labels[k8sWarmPoolLabel] == "true" {
			continue
		}
		for node, sel := range selectors {
			if sel.matches(p.Metadata.Labels) {
				out[node]++
			}
		}
	}
	return out, nil
}

// k8sCrossCommand is the probe's shell command (busybox): it prints its
// own DNS server (its worker's gateway), tries its own gateway's proxy
// port, then each target "ip:port:proto" that is not its own, all at once.
// Each try prints one line: who, proto, address, port, nc's or nslookup's
// exit code, for TCP the seconds it took, and what it said.
func k8sCrossCommand(ownPort int, targets []string) string {
	return ": " + k8sCrossMarker + "\n" +
		`self=$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null)` + "\n" +
		`echo "self $self"` + "\n" +
		`command -v nc >/dev/null 2>&1 || { echo no-nc; exit 0; }` + "\n" +
		`b() { if command -v timeout >/dev/null 2>&1; then timeout ` + strconv.Itoa(k8sCrossTryBound) + ` "$@"; else "$@"; fi; }` + "\n" +
		`tcp() { s=$(date +%s); m=$(b nc -z -w ` + strconv.Itoa(k8sCrossConnectTimeout) + ` "$2" "$3" 2>&1); r=$?; echo "$1 tcp $2 $3 rc=$r t=$(($(date +%s)-s)) $(echo $m)"; }` + "\n" +
		`udp() { command -v nslookup >/dev/null 2>&1 || { echo "$1 udp $2 $3 no-nslookup"; return; }; m=$(b nslookup aerolvm-verify.invalid "$2" 2>&1); r=$?; echo "$1 udp $2 $3 rc=$r $(echo $m)"; }` + "\n" +
		`[ -n "$self" ] && tcp own "$self" ` + strconv.Itoa(ownPort) + " &\n" +
		`for x in ` + strings.Join(targets, " ") + `; do ip=${x%%:*}; r=${x#*:}; p=${r%%:*}; k=${r#*:}; [ "$ip" = "$self" ] && continue; if [ "$k" = udp ]; then udp peer "$ip" "$p" & else tcp peer "$ip" "$p" & fi; done` + "\n" +
		"wait\ntrue"
}

// k8sCrossLine is one parsed try.
type k8sCrossLine struct {
	who, proto, addr string
	port             int
	try              k8sCrossTry
	connected        bool // nc made the connection
	said             string
}

// k8sParseCrossLine reads one try's line. A TCP try answered when nc
// connected, or failed before its timeout (a refusal: the packets got
// there); it timed out only when nc failed after the whole timeout. A UDP
// try timed out only on nslookup's "connection timed out"; any other
// output is an answer. A line with no exit code, or no nslookup, did not
// run.
func k8sParseCrossLine(line string) (k8sCrossLine, bool) {
	f := strings.Fields(line)
	if len(f) < 5 || (f[0] != "own" && f[0] != "peer") {
		return k8sCrossLine{}, false
	}
	port, err := strconv.Atoi(f[3])
	if err != nil {
		return k8sCrossLine{}, false
	}
	l := k8sCrossLine{who: f[0], proto: f[1], addr: f[2], port: port}
	rc, ok := strings.CutPrefix(f[4], "rc=")
	if !ok {
		l.said = strings.Join(f[4:], " ")
		return l, true
	}
	code, err := strconv.Atoi(rc)
	if err != nil {
		return l, true
	}
	switch l.proto {
	case "tcp":
		if len(f) < 6 {
			return l, true
		}
		secs, err := strconv.Atoi(strings.TrimPrefix(f[5], "t="))
		if err != nil || !strings.HasPrefix(f[5], "t=") {
			return l, true
		}
		l.said = strings.Join(f[6:], " ")
		switch {
		case code == 0:
			l.try, l.connected, l.said = k8sTryAnswered, true, "took the connection"
		case secs >= k8sCrossConnectTimeout:
			l.try = k8sTryTimedOut
		default:
			l.try = k8sTryAnswered
		}
	case "udp":
		l.said = strings.Join(f[5:], " ")
		// 124 and 143: the try bound stopped it (coreutils and busybox).
		if strings.Contains(l.said, "timed out") || code == 124 || code == 143 {
			l.try = k8sTryTimedOut
		} else {
			l.try = k8sTryAnswered
		}
	}
	return l, true
}

// k8sCrossWorkerGateways runs the probe (see the top of this file).
func k8sCrossWorkerGateways(ctx context.Context, env k8sEnv, o k8sVerifyOptions, pm *k8sPodModeInstall, policies []k8sNetworkPolicy, policiesErr error) k8sCheck {
	const name = k8sRuleCrossGateway
	notProven := func(why string) k8sCheck {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: "not proven: " + why}
	}
	type worker struct {
		node, addr string
		ports      []k8sGatewayPort
	}
	var workers []worker
	for _, w := range pm.workers {
		if node := w.Metadata.Labels[k8sNodeLabel]; node != "" && k8sIPv4(w.Status.PodIP) {
			workers = append(workers, worker{node: node, addr: w.Status.PodIP, ports: w.k8sGatewayPorts()})
		}
	}
	if len(workers) < 2 {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: fmt.Sprintf("%d pod-mode worker(s) with an address and the %s label: no other worker's gateway to try", len(workers), k8sNodeLabel)}
	}
	if policiesErr != nil {
		return notProven("the sandbox namespace's NetworkPolicies could not be read, so no worker's sandbox pods can be found: " + policiesErr.Error())
	}
	selectors := map[string]*k8sLabelSelector{}
	for _, np := range policies {
		for _, w := range workers {
			if np.Metadata.Name == w.node+"-gateway" {
				sel := np.Spec.PodSelector
				selectors[w.node] = &sel
			}
		}
	}
	before, err := k8sSandboxPodsByWorker(ctx, env, pm.sandboxNS, selectors)
	if err != nil {
		return notProven("the sandbox pods could not be read: " + err.Error())
	}
	// Workers running a sandbox first: only those can prove anything.
	slices.SortStableFunc(workers, func(a, b worker) int {
		return cmp.Or(cmp.Compare(min(before[b.node], 1), min(before[a.node], 1)), cmp.Compare(a.node, b.node))
	})
	skipped := 0
	if len(workers) > k8sCrossMaxWorkers {
		skipped, workers = len(workers)-k8sCrossMaxWorkers, workers[:k8sCrossMaxWorkers]
	}
	ownPort := 0
	var targets []string
	for _, w := range workers {
		for _, p := range w.ports {
			if p.proto == "tcp" && ownPort == 0 {
				ownPort = p.port
			}
			targets = append(targets, fmt.Sprintf("%s:%d:%s", w.addr, p.port, p.proto))
		}
	}
	if ownPort == 0 {
		return notProven("the worker pods' egress containers list no TCP port to try")
	}
	command := k8sCrossCommand(ownPort, targets)
	out, ran := "", false
	for _, rt := range o.probeRuntimes {
		got, err := env.probe(ctx, o.probeImage, rt, command)
		if err != nil {
			if strings.Contains(err.Error(), `policy rule "runtimes"`) {
				continue
			}
			return notProven("the probe sandbox did not run: " + err.Error())
		}
		out, ran = got, true
		break
	}
	if !ran {
		return notProven("no probe sandbox could be made: set --probe-runtimes to a runtime this install allows")
	}
	after, err := k8sSandboxPodsByWorker(ctx, env, pm.sandboxNS, selectors)
	if err != nil {
		return notProven("the sandbox pods could not be read after the probe: " + err.Error())
	}

	self := ""
	tries := map[string][]k8sCrossLine{} // by address
	var own *k8sCrossLine
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "no-nc":
			return notProven("the probe image (" + o.probeImage + ") has no nc; set --probe-image to one with busybox")
		case strings.HasPrefix(line, "self "):
			self = strings.TrimSpace(strings.TrimPrefix(line, "self "))
		default:
			if l, ok := k8sParseCrossLine(line); ok {
				if l.who == "own" {
					own = &l
				} else {
					tries[l.addr] = append(tries[l.addr], l)
				}
			}
		}
	}
	home := ""
	for _, w := range workers {
		if w.addr == self {
			home = w.node
		}
	}
	if home == "" {
		// A worker past the cap could be its own; without knowing its
		// gateway no answer can be told apart from its own.
		return notProven(fmt.Sprintf("the probe sandbox's DNS server (%q) is no tried worker's gateway address, so its own gateway is unknown", self))
	}
	ownOK := own != nil && own.connected

	var answered, proven, unproven []string
	for _, w := range workers {
		if w.node == home {
			continue
		}
		var hit, quiet, notRun []string
		for _, p := range w.ports {
			var l *k8sCrossLine
			for i := range tries[w.addr] {
				if t := tries[w.addr][i]; t.port == p.port && t.proto == p.proto {
					l = &tries[w.addr][i]
				}
			}
			switch {
			case l == nil || l.try == k8sTryNotRun:
				notRun = append(notRun, p.String())
			case l.try == k8sTryAnswered && (ownOK || l.connected || p.proto == "udp"):
				// A refusal counts only when the tool is known to work: its
				// own gateway took the connection.
				hit = append(hit, fmt.Sprintf("%s %s", p, strings.TrimSpace(cmp.Or(l.said, "answered"))))
			case l.try == k8sTryAnswered:
				notRun = append(notRun, p.String())
			default:
				quiet = append(quiet, p.String())
			}
		}
		counts := fmt.Sprintf("%d sandbox pod(s) before, %d after", before[w.node], after[w.node])
		switch {
		case len(hit) > 0:
			answered = append(answered, fmt.Sprintf("%s (%s) answered: %s", w.node, w.addr, strings.Join(hit, "; ")))
		case selectors[w.node] == nil:
			unproven = append(unproven, w.node+": no "+w.node+"-gateway policy selects its sandbox pods")
		case len(notRun) > 0:
			unproven = append(unproven, fmt.Sprintf("%s: %s not tried", w.node, strings.Join(notRun, ", ")))
		case !ownOK:
			unproven = append(unproven, w.node+": the probe's own gateway did not take a connection, so a timeout may be the probe's own network")
		case before[w.node] == 0 || after[w.node] == 0:
			unproven = append(unproven, fmt.Sprintf("%s: it ran no sandbox pod both before and after (%s), so its gateway policy selected nothing", w.node, counts))
		default:
			proven = append(proven, fmt.Sprintf("%s (%s: %s timed out; %s)", w.node, w.addr, strings.Join(quiet, ", "), counts))
		}
	}
	if skipped > 0 {
		unproven = append(unproven, fmt.Sprintf("%d more worker(s) not tried (verify tries %d)", skipped, k8sCrossMaxWorkers))
	}
	lead := fmt.Sprintf("a probe sandbox on %s", home)
	if ownOK {
		lead += fmt.Sprintf(" reached its own gateway (%s:%d)", self, ownPort)
	}
	switch {
	case len(answered) > 0:
		return k8sCheck{Name: name, Result: k8sFail, Detail: lead + "; another worker's gateway answered it: " + strings.Join(answered, "; ")}
	case len(proven) > 0:
		detail := lead + "; no answer from " + strings.Join(proven, "; ")
		if len(unproven) > 0 {
			detail += "; not proven: " + strings.Join(unproven, "; ")
		}
		return k8sCheck{Name: name, Result: k8sPass, Detail: detail}
	}
	return notProven(lead + "; " + strings.Join(unproven, "; ") + ". Run verify again while another worker runs a sandbox")
}

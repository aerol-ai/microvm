package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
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
// It fails only on proof that packets got through: a TCP connection made,
// or a DNS reply. Like the live kit (integration-tests/k8s/podmode-cluster.sh,
// probe_line), it passes a port only when the try times out. A try refused
// at once proves neither: the refusal may come from the other worker's
// pod, or from a network plugin that rejects blocked packets instead of
// dropping them, so it is "not proven". So is a probe that did not run,
// and a timeout that may not be the walls' doing: one from a worker that
// did not run a sandbox pod, selected by its gateway policy's labels and
// not parked, both before and after the probe (with none, its policy
// selected nothing, and the drop is the default), or one while the
// probe's own gateway took no connection (then every timeout may be the
// probe's own network).
//
// It stays bounded on a large cell. One read of the AerolNodes ranks the
// workers by the sandboxes they report; at most k8sCrossMaxWorkers of them
// are tried; the reads of sandbox pods (before and after) ask for those
// workers' pods only. The tries run at the same time in one probe sandbox,
// so the probe takes about one DNS timeout (5 s, k8sCrossTryBound at most).
//
// On a quiet cluster no other worker runs a sandbox, so nothing could be
// proven. Then verify makes a second probe sandbox on another worker
// (k8sCrossSecond) and holds it through the probe, so the wall has a
// sandbox to be proven against. That costs one more create and delete, a
// read of each of the two probe pods, and one more read of the tried
// workers' sandbox pods. Where another worker already runs a sandbox, no
// second one is made: with one busy worker, the probe's pod is read to
// tell it is not that one; with two, not even that.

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
	// k8sCrossRefused is what a refused try reports.
	k8sCrossRefused = "refused at once; the network may reject rather than drop"
	// k8sCrossSecondTries bounds the creates of the second probe sandbox
	// when it cannot be placed by zone (the workers share one zone): one
	// that lands on the probe's own worker proves nothing, so it is deleted
	// and made once more.
	k8sCrossSecondTries = 2
	// k8sZoneEnv is a worker's zone (the operator copies the machine's
	// zone into it), the label a create's placement zone matches.
	k8sZoneEnv = "SB_NODE_ZONE"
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
	// k8sTryRefused: the tool said "refused". Proves neither way.
	k8sTryRefused
	// k8sTryFailed: failed before its timeout, saying nothing more. A
	// refusal when the tool is known to work (its own gateway took the
	// connection); else the tool itself may not work, and it did not run.
	k8sTryFailed
	// k8sTryAnswered: a connection made, or a DNS reply. The packets got
	// through.
	k8sTryAnswered
)

// k8sAerolNodeSandboxes is how many sandboxes each AerolNode reports
// (status.sandboxes), by name, which is the aerolvm.io/node label of its
// pods. One read of the release namespace.
func k8sAerolNodeSandboxes(ctx context.Context, env k8sEnv, ns string) (map[string]int, error) {
	raw, err := env.kubectl(ctx, "get", "aerolnodes", "-n", ns, "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Status struct {
				Sandboxes int `json:"sandboxes"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("kubectl output: %w", err)
	}
	out := map[string]int{}
	for _, n := range list.Items {
		out[n.Metadata.Name] = n.Status.Sandboxes
	}
	return out, nil
}

// k8sCrossPodSelector asks for the sandbox pods of the given workers only,
// so the read stays small however many sandboxes the cell runs.
func k8sCrossPodSelector(nodes []string) string {
	return k8sComponent + "=sandbox," + k8sNodeLabel + " in (" + strings.Join(nodes, ",") + ")"
}

// k8sSandboxPodsByWorker counts, for each of the given workers, its sandbox
// pods that its own gateway policy selects: running, not being removed,
// not parked in a warm pool. One read, of those workers' pods. The pod
// named held is verify's own second probe sandbox: it counts even with the
// warm-pool label, which a pod the warm pool made keeps once a create
// claims it, as verify knows a sandbox runs in it.
func k8sSandboxPodsByWorker(ctx context.Context, env k8sEnv, ns string, selectors map[string]*k8sLabelSelector, nodes []string, held string) (map[string]int, error) {
	out := map[string]int{}
	if len(nodes) == 0 {
		return out, nil
	}
	raw, err := env.kubectl(ctx, "get", "pods", "-n", ns, "-l", k8sCrossPodSelector(nodes), "-o", "json")
	if err != nil {
		return nil, err
	}
	var list k8sPodList
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("kubectl output: %w", err)
	}
	for _, p := range list.Items {
		parked := p.Metadata.Labels[k8sWarmPoolLabel] == "true" && p.Metadata.Name != held
		if p.Status.Phase != "Running" || p.Metadata.DeletionTimestamp != "" || parked {
			continue
		}
		// A pod counts only for the worker it runs on: a policy that also
		// selects other workers' pods must not borrow them.
		node := p.Metadata.Labels[k8sNodeLabel]
		if sel := selectors[node]; sel != nil && sel.matches(p.Metadata.Labels) {
			out[node]++
		}
	}
	return out, nil
}

// k8sPodWorker is the worker whose sandbox pod is named pod (its
// aerolvm.io/node label): one read of that one pod. In pod mode a
// sandbox's container_id is its pod's name.
func k8sPodWorker(ctx context.Context, env k8sEnv, ns, pod string) (string, error) {
	if pod == "" {
		return "", errors.New("the server named no pod for it")
	}
	raw, err := env.kubectl(ctx, "get", "pod", pod, "-n", ns, "-o", "json")
	if err != nil {
		return "", err
	}
	var p k8sPod
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", fmt.Errorf("kubectl output: %w", err)
	}
	if node := p.Metadata.Labels[k8sNodeLabel]; node != "" {
		return node, nil
	}
	return "", fmt.Errorf("pod %s has no %s label", pod, k8sNodeLabel)
}

// k8sCrossSecond makes the second probe sandbox, of runtime, on another
// worker than home (the probe's own), and finds which worker took it. With
// zone set it goes there first, and a worker in another zone than home's
// is another worker for sure. Without one, the cell places it. One that
// lands on home is deleted and made again, with no zone (the workers' zone
// settings and where the cell put it disagree, so the zone is no help), up
// to k8sCrossSecondTries times in all, so at most one waits at a time. It returns the sandbox (the caller
// releases it) and its worker, or why there is none. A create the server
// refuses (no room, a quota, a placement no worker meets) is a why, so the
// rule says "not proven" with the server's words.
func k8sCrossSecond(ctx context.Context, env k8sEnv, image, runtime, ns, home, zone string) (*k8sHeld, string, string) {
	zoned := zone != ""
	for try := 1; ; try++ {
		h, err := env.hold(ctx, image, runtime, zone)
		if err != nil {
			return nil, "", "verify's second probe sandbox, for another worker, could not be made: " + err.Error()
		}
		node, err := k8sPodWorker(ctx, env, ns, h.pod)
		switch {
		case err != nil:
			h.release()
			return nil, "", "verify's second probe sandbox was made, but its worker could not be read, so it was deleted: " + err.Error()
		case node != home:
			return h, node, ""
		}
		h.release()
		if try == k8sCrossSecondTries {
			why := "all workers share one zone, so verify cannot place it on another"
			if zoned {
				why = "the zone verify chose for it did not keep it off that worker"
			}
			return nil, "", fmt.Sprintf("verify's second probe sandbox landed on %s, the probe's own worker, %d time(s): %s", home, try, why)
		}
		zone = ""
	}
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
	said             string
}

// k8sSaysRefused reports a try whose tool said the connection was refused
// (nc's "Connection refused", nslookup's read error): a second signal, next
// to the time, for a refusal that took its time.
func k8sSaysRefused(said string) bool {
	return strings.Contains(strings.ToLower(said), "refused")
}

// k8sParseCrossLine reads one try's line. A TCP try answered only when nc
// connected; it was refused when nc said so; it timed out when it failed
// after the whole timeout, and failed when it failed before it. A UDP try
// answered only when nslookup printed a reply ("Server:", or "can't find"
// for an error reply such as NXDOMAIN or REFUSED); it was refused when
// nslookup said so, and timed out on "connection timed out" or the try
// bound. A line with no exit code, or no nslookup, did not run.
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
			l.try, l.said = k8sTryAnswered, "took the connection"
		case k8sSaysRefused(l.said):
			l.try = k8sTryRefused
		case secs >= k8sCrossConnectTimeout:
			l.try = k8sTryTimedOut
		default:
			l.try = k8sTryFailed
		}
	case "udp":
		l.said = strings.Join(f[5:], " ")
		switch {
		// First: an error reply's REFUSED is a reply, not a refusal.
		case strings.Contains(l.said, "Server:") || strings.Contains(l.said, "can't find"):
			l.try = k8sTryAnswered
		case k8sSaysRefused(l.said):
			l.try = k8sTryRefused
		// 124 and 143: the try bound stopped it (coreutils and busybox).
		case strings.Contains(l.said, "timed out") || code == 124 || code == 143:
			l.try = k8sTryTimedOut
		default:
			l.try = k8sTryFailed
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
	if o.noProbes {
		// The rule tries the gateways from probe sandboxes.
		return k8sCheck{Name: name, Result: k8sSkip, Detail: k8sNoProbesSkip}
	}
	type worker struct {
		node, addr, zone string
		ports            []k8sGatewayPort
		runtimes         map[string]bool // the runtimes it offers (SB_KUBEPOD_RUNTIME_CLASSES)
	}
	var workers []worker
	for _, w := range pm.workers {
		if node := w.Metadata.Labels[k8sNodeLabel]; node != "" && k8sIPv4(w.Status.PodIP) {
			workers = append(workers, worker{node: node, addr: w.Status.PodIP, zone: strings.TrimSpace(w.agentEnv(k8sZoneEnv)), ports: w.k8sGatewayPorts(),
				runtimes: w.k8sPodRuntimes()})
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
	// Only a worker that runs a sandbox its policy selects can prove
	// anything, so try those first: with a policy, then the most sandboxes
	// by their AerolNodes (one read, where counting every sandbox pod
	// would not scale), then by name. Without the AerolNodes, by name.
	sandboxes, nodesErr := k8sAerolNodeSandboxes(ctx, env, o.namespace)
	hasPolicy := func(w worker) int {
		if selectors[w.node] != nil {
			return 1
		}
		return 0
	}
	// plan picks the workers to try, first (the second probe sandbox's
	// worker, when there is one) ahead of the rest, and what to read and
	// try for them.
	var tried []worker
	var counted, targets []string // the tried workers whose sandbox pods are read; the ports to try
	ownPort := 0
	plan := func(first string) {
		isFirst := func(w worker) int {
			if w.node == first {
				return 1
			}
			return 0
		}
		slices.SortStableFunc(workers, func(a, b worker) int {
			return cmp.Or(cmp.Compare(isFirst(b), isFirst(a)), cmp.Compare(hasPolicy(b), hasPolicy(a)),
				cmp.Compare(sandboxes[b.node], sandboxes[a.node]), cmp.Compare(a.node, b.node))
		})
		tried = workers[:min(len(workers), k8sCrossMaxWorkers)]
		counted, targets, ownPort = nil, nil, 0
		for _, w := range tried {
			if selectors[w.node] != nil {
				counted = append(counted, w.node)
			}
			for _, p := range w.ports {
				if p.proto == "tcp" && ownPort == 0 {
					ownPort = p.port
				}
				targets = append(targets, fmt.Sprintf("%s:%d:%s", w.addr, p.port, p.proto))
			}
		}
	}
	plan("")
	if ownPort == 0 {
		return notProven("the worker pods' egress containers list no TCP port to try")
	}
	before, err := k8sSandboxPodsByWorker(ctx, env, pm.sandboxNS, selectors, counted, "")
	if err != nil {
		return notProven("the sandbox pods could not be read: " + err.Error())
	}
	// The probe sandbox is held, not run at once: where it runs decides
	// whether a second one is needed, and where that one goes.
	var probe *k8sHeld
	runtime := ""
	for _, rt := range o.probeRuntimes {
		h, err := env.hold(ctx, o.probeImage, rt, "")
		if err != nil {
			if k8sProbeMoot(rt, err) != "" {
				continue
			}
			return notProven("the probe sandbox did not run: " + err.Error())
		}
		probe, runtime = h, rt
		break
	}
	if probe == nil {
		return notProven(k8sNothingProbed)
	}
	defer probe.release()

	// A second probe sandbox, when no worker but the probe's own may run
	// one. With two busy workers, one of them is another worker wherever
	// the probe runs, so its pod is not even read.
	var busy []string
	for _, n := range counted {
		if before[n] > 0 {
			busy = append(busy, n)
		}
	}
	var second *k8sHeld
	var secondNode, secondWhy string
	if len(busy) < 2 {
		probeNode, err := k8sPodWorker(ctx, env, pm.sandboxNS, probe.pod)
		switch {
		case err != nil:
			secondWhy = "verify could not tell which worker its probe sandbox runs on, so it made no second one: " + err.Error()
		case len(busy) == 0 || busy[0] == probeNode:
			// Another zone than the probe's is another worker for sure:
			// the first such zone of a worker that could prove the wall
			// and offers the probe's runtime (else the create in that zone
			// would be refused, or land on a worker that cannot prove it).
			zone := ""
			if i := slices.IndexFunc(workers, func(w worker) bool { return w.node == probeNode }); i >= 0 {
				if j := slices.IndexFunc(workers, func(w worker) bool {
					return w.node != probeNode && selectors[w.node] != nil && w.zone != "" && w.zone != workers[i].zone && w.runtimes[runtime]
				}); j >= 0 {
					zone = workers[j].zone
				}
			}
			second, secondNode, secondWhy = k8sCrossSecond(ctx, env, o.probeImage, runtime, pm.sandboxNS, probeNode, zone)
		}
	}
	heldPod := ""
	if second != nil {
		defer second.release()
		// Its worker is tried first, and read again now that it runs there.
		heldPod = second.pod
		plan(secondNode)
		if before, err = k8sSandboxPodsByWorker(ctx, env, pm.sandboxNS, selectors, counted, heldPod); err != nil {
			return notProven("the sandbox pods could not be read with verify's second probe sandbox: " + err.Error())
		}
	}
	out, err := probe.run(ctx, k8sCrossCommand(ownPort, targets))
	if err != nil {
		return notProven("the probe sandbox did not run: " + err.Error())
	}
	after, err := k8sSandboxPodsByWorker(ctx, env, pm.sandboxNS, selectors, counted, heldPod)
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
	// Its own worker is found among all of them: the probe lands where the
	// cell puts it, often on a worker past the cap.
	home, homeTried := "", false
	for _, w := range workers {
		if w.addr == self {
			home = w.node
			homeTried = slices.ContainsFunc(tried, func(t worker) bool { return t.node == home })
		}
	}
	if home == "" {
		return notProven(fmt.Sprintf("the probe sandbox's DNS server (%q) is no worker's gateway address, so its own gateway is unknown", self))
	}
	ownOK := own != nil && own.try == k8sTryAnswered

	var answered, proven, unproven []string
	needSandbox := false
	for _, w := range tried {
		if w.node == home {
			continue
		}
		var hit, quiet, refused, notRun []string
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
			case l.try == k8sTryAnswered:
				// A connection or a reply fails the rule whatever else the
				// probe saw: the packets got through.
				hit = append(hit, fmt.Sprintf("%s %s", p, strings.TrimSpace(cmp.Or(l.said, "answered"))))
			case l.try == k8sTryRefused, l.try == k8sTryFailed && ownOK:
				refused = append(refused, p.String())
			case l.try == k8sTryFailed:
				notRun = append(notRun, p.String())
			default:
				quiet = append(quiet, p.String())
			}
		}
		var why []string
		if len(notRun) > 0 {
			why = append(why, strings.Join(notRun, ", ")+" not tried")
		}
		if len(refused) > 0 {
			why = append(why, strings.Join(refused, ", ")+" "+k8sCrossRefused)
		}
		counts := fmt.Sprintf("%d sandbox pod(s) before, %d after", before[w.node], after[w.node])
		mark := ""
		if second != nil && w.node == secondNode {
			mark = ", verify's second probe sandbox among them"
		}
		switch {
		case len(hit) > 0:
			answered = append(answered, fmt.Sprintf("%s (%s) answered: %s", w.node, w.addr, strings.Join(hit, "; ")))
		case selectors[w.node] == nil:
			unproven = append(unproven, w.node+": no "+w.node+"-gateway policy selects its sandbox pods")
		case len(why) > 0:
			unproven = append(unproven, w.node+": "+strings.Join(why, ", and "))
		case !ownOK:
			unproven = append(unproven, w.node+": the probe's own gateway did not take a connection, so a timeout may be the probe's own network")
		case before[w.node] == 0 || after[w.node] == 0:
			needSandbox = true
			unproven = append(unproven, fmt.Sprintf("%s: it ran no sandbox pod both before and after (%s), so its gateway policy selected nothing", w.node, counts))
		default:
			proven = append(proven, fmt.Sprintf("%s (%s: %s timed out; %s%s)", w.node, w.addr, strings.Join(quiet, ", "), counts, mark))
		}
	}
	if skipped := len(workers) - len(tried); skipped > 0 {
		if !homeTried {
			skipped-- // its own worker is not one to try
		}
		picked := ""
		if nodesErr != nil {
			picked = "; the AerolNodes could not be read (" + nodesErr.Error() + "), so it picked them by name"
		}
		if skipped > 0 {
			unproven = append(unproven, fmt.Sprintf("%d more worker(s) not tried (verify tries %d%s)", skipped, k8sCrossMaxWorkers, picked))
		}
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
	if secondWhy != "" {
		unproven = append(unproven, secondWhy)
	}
	detail := lead + "; " + strings.Join(unproven, "; ")
	if needSandbox {
		detail += ". Run verify again while another worker runs a sandbox"
	}
	return notProven(detail)
}

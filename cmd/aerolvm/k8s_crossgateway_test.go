package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// crossWorker is a cluster-mode pod-mode worker pod, named for its
// AerolNode, with its gateway at ip.
func crossWorker(node, ip string) string {
	labels := `"app.kubernetes.io/name":"aerolvm","aerolvm.io/cluster":"prod","app.kubernetes.io/component":"worker","aerolvm.io/node":"` + node + `"`
	return k8sPodWorkerJSON(node, labels, "53", ip)
}

// crossPolicy is the operator's <node>-gateway policy: node's sandbox
// pods may reach node's gateway.
func crossPolicy(node string) string {
	return `{"metadata":{"name":"` + node + `-gateway"},"spec":{"podSelector":{"matchLabels":{"aerolvm.io/node":"` + node + `","app.kubernetes.io/component":"sandbox"}},"policyTypes":["Egress"],
  "egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-workers"}},"podSelector":{"matchLabels":{"aerolvm.io/node":"` + node + `","app.kubernetes.io/component":"worker"}}}],
    "ports":[{"protocol":"TCP","port":15080},{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]}]}}`
}

// crossSandboxPod is a sandbox pod on node: running, or in phase, parked
// in the warm pool, or being removed.
func crossSandboxPod(name, node, phase string, parked, deleting bool) string {
	labels := `"app.kubernetes.io/component":"sandbox","aerolvm.io/node":"` + node + `"`
	if parked {
		labels += `,"aerolvm.io/warm-pool":"true"`
	}
	del := ""
	if deleting {
		del = `,"deletionTimestamp":"2026-12-06T10:00:00Z"`
	}
	return `{"metadata":{"name":"` + name + `","labels":{` + labels + `}` + del + `},"spec":{"containers":[{"name":"sandbox","image":"alpine:3.20"}]},"status":{"phase":"` + phase + `","podIP":"10.244.9.9"}}`
}

func crossItems(items ...string) string { return `{"items":[` + strings.Join(items, ",") + `]}` }

// crossAerolNodes lists AerolNodes with the sandboxes each reports.
func crossAerolNodes(sandboxes map[string]int) string {
	var items []string
	for node, n := range sandboxes {
		items = append(items, fmt.Sprintf(`{"metadata":{"name":%q},"spec":{"role":"worker"},"status":{"state":"Serving","sandboxes":%d}}`, node, n))
	}
	return crossItems(items...)
}

// crossTimedOut is every try from worker a's sandbox to worker b's
// gateway timing out, its own gateway taking the connection.
const crossTimedOut = `self 10.244.2.9
own tcp 10.244.2.9 15080 rc=0 t=0
peer tcp 10.244.3.4 15080 rc=1 t=3 nc: timed out
peer udp 10.244.3.4 53 rc=1 ;; connection timed out; no servers could be reached
peer tcp 10.244.3.4 53 rc=1 t=3 nc: timed out
`

// crossFixture is two pod-mode workers, a on 10.244.2.9 and b on
// 10.244.3.4, each with its gateway policy, and a sandbox running on b.
// The probe sandbox (probe-1) lands on a; a second one would land on b.
func crossFixture(t *testing.T) (*fakeK8s, *k8sPodModeInstall, []k8sNetworkPolicy) {
	t.Helper()
	var list k8sPodList
	if err := json.Unmarshal([]byte(crossItems(crossWorker("prod-worker-a", "10.244.2.9"), crossWorker("prod-worker-b", "10.244.3.4"))), &list); err != nil {
		t.Fatal(err)
	}
	var policies k8sNetworkPolicyList
	if err := json.Unmarshal([]byte(crossItems(crossPolicy("prod-worker-a"), crossPolicy("prod-worker-b"))), &policies); err != nil {
		t.Fatal(err)
	}
	f := goodK8s()
	f.aerolNodes = crossAerolNodes(map[string]int{"prod-worker-a": 0, "prod-worker-b": 1})
	f.sandboxPods = []string{crossItems(crossSandboxPod("sb-b1-0", "prod-worker-b", "Running", false, false))}
	f.crossOut = crossTimedOut
	f.heldOn = map[string]string{"probe-1": "prod-worker-a", "probe-2": "prod-worker-b"}
	return f, k8sPodModeOf(list.Items), policies.Items
}

var k8sCrossOpts = k8sVerifyOptions{namespace: "aerolvm-system", workerNamespace: k8sWorkerNS, probeImage: "alpine:3.20", probeRuntimes: []string{"docker", "gvisor"}}

// The cross-worker gateway probe fails only on proof that packets got
// through: a connection made, or a DNS reply. It passes a port only when
// the try times out, its own gateway took the connection, and the other
// worker ran a sandbox pod its gateway policy selects, before and after.
// A refusal, which a network that rejects rather than drops also gives,
// and anything else short of proof, is "not proven": a skip, never a pass.
func TestK8sCrossWorkerGateways(t *testing.T) {
	replace := func(old, new string) func(f *fakeK8s) {
		return func(f *fakeK8s) { f.crossOut = strings.Replace(f.crossOut, old, new, 1) }
	}
	const (
		ownTimedOut = "own tcp 10.244.2.9 15080 rc=1 t=3 nc: timed out"
		udpTimedOut = ";; connection timed out; no servers could be reached"
		tcp53       = "peer tcp 10.244.3.4 53 rc=1 t=3 nc: timed out"
	)
	for _, tc := range []struct {
		name   string
		change func(f *fakeK8s)
		result string
		want   string // in the detail; a trailing $ marks its end
	}{
		{"every port times out", nil, k8sPass,
			"a probe sandbox on prod-worker-a reached its own gateway (10.244.2.9:15080); no answer from prod-worker-b (10.244.3.4: 15080/tcp, 53/udp, 53/tcp timed out; 1 sandbox pod(s) before, 1 after)$"},
		{"the other proxy takes the connection", replace("peer tcp 10.244.3.4 15080 rc=1 t=3 nc: timed out", "peer tcp 10.244.3.4 15080 rc=0 t=0"), k8sFail,
			"another worker's gateway answered it: prod-worker-b (10.244.3.4) answered: 15080/tcp took the connection"},
		{"the other DNS answers over UDP", replace(udpTimedOut, "Server: 10.244.3.4 Address: 10.244.3.4:53 ** server can't find aerolvm-verify.invalid: REFUSED"), k8sFail,
			"53/udp Server: 10.244.3.4"},
		{"an error reply is a reply", replace(udpTimedOut, "** server can't find aerolvm-verify.invalid: NXDOMAIN"), k8sFail,
			"prod-worker-b (10.244.3.4) answered: 53/udp ** server can't find aerolvm-verify.invalid: NXDOMAIN"},
		{"its own gateway is silent, and the other DNS answers over UDP", func(f *fakeK8s) {
			replace("own tcp 10.244.2.9 15080 rc=0 t=0", ownTimedOut)(f)
			replace(udpTimedOut, "Server: 10.244.3.4 Address: 10.244.3.4:53")(f)
		}, k8sFail, "a probe sandbox on prod-worker-a; another worker's gateway answered it: prod-worker-b (10.244.3.4) answered: 53/udp Server: 10.244.3.4 Address: 10.244.3.4:53$"},
		{"a connection is an answer even then", func(f *fakeK8s) {
			replace("own tcp 10.244.2.9 15080 rc=0 t=0", "own tcp 10.244.2.9 15080 rc=1 t=3")(f)
			replace("peer tcp 10.244.3.4 15080 rc=1 t=3 nc: timed out", "peer tcp 10.244.3.4 15080 rc=0 t=0")(f)
		}, k8sFail, "a probe sandbox on prod-worker-a; another worker's gateway answered it: prod-worker-b (10.244.3.4) answered: 15080/tcp took the connection"},
		{"the other DNS port refuses at once", replace(tcp53, "peer tcp 10.244.3.4 53 rc=1 t=0 nc: can't connect to remote host (10.244.3.4): Connection refused"), k8sSkip,
			"not proven: a probe sandbox on prod-worker-a reached its own gateway (10.244.2.9:15080); prod-worker-b: 53/tcp refused at once; the network may reject rather than drop$"},
		{"a refusal that took its time is still a refusal", replace(tcp53, "peer tcp 10.244.3.4 53 rc=1 t=3 nc: can't connect to remote host (10.244.3.4): Connection refused"), k8sSkip,
			"prod-worker-b: 53/tcp refused at once"},
		{"a quick failure while its own gateway works is a refusal", replace("peer tcp 10.244.3.4 15080 rc=1 t=3 nc: timed out", "peer tcp 10.244.3.4 15080 rc=1 t=0 nc: No route to host"), k8sSkip,
			"prod-worker-b: 15080/tcp refused at once"},
		{"the network rejects UDP", replace(udpTimedOut, "nslookup: read: Connection refused "+udpTimedOut), k8sSkip,
			"prod-worker-b: 53/udp refused at once; the network may reject rather than drop$"},
		{"a refused port and a missing one", func(f *fakeK8s) {
			replace(udpTimedOut, "nslookup: read: Connection refused")(f)
			replace(tcp53+"\n", "")(f)
		}, k8sSkip, "prod-worker-b: 53/tcp not tried, and 53/udp refused at once"},
		{"the other worker runs no sandbox, and there is no room for a second probe", func(f *fakeK8s) {
			f.sandboxPods, f.secondErr = []string{crossItems()}, errors.New("api 503: no worker has room for the sandbox")
		}, k8sSkip,
			"not proven: a probe sandbox on prod-worker-a reached its own gateway (10.244.2.9:15080); prod-worker-b: it ran no sandbox pod both before and after (0 sandbox pod(s) before, 0 after), so its gateway policy selected nothing; verify's second probe sandbox, for another worker, could not be made: api 503: no worker has room for the sandbox. Run verify again while another worker runs a sandbox$"},
		{"its sandbox ended during the probe", func(f *fakeK8s) {
			f.sandboxPods = []string{f.sandboxPods[0], crossItems(crossSandboxPod("sb-b1-0", "prod-worker-b", "Succeeded", false, false))}
		}, k8sSkip, "(1 sandbox pod(s) before, 0 after)"},
		{"a sandbox appeared during the probe", func(f *fakeK8s) {
			f.sandboxPods, f.secondErr = []string{crossItems(), f.sandboxPods[0]}, errors.New("quota")
		}, k8sSkip, "(0 sandbox pod(s) before, 1 after)"},
		{"verify's second probe sandbox was not seen before the probe", func(f *fakeK8s) {
			f.sandboxPods = []string{crossItems(), crossItems(), crossItems(crossSandboxPod("probe-2", "prod-worker-b", "Running", false, false))}
		}, k8sSkip, "(0 sandbox pod(s) before, 1 after)"},
		{"parked and departing pods are no sandbox", func(f *fakeK8s) {
			f.sandboxPods = []string{crossItems(crossSandboxPod("park-0", "prod-worker-b", "Running", true, false), crossSandboxPod("sb-old-0", "prod-worker-b", "Running", false, true),
				crossSandboxPod("sb-a1-0", "prod-worker-a", "Running", false, false))}
		}, k8sSkip, "(0 sandbox pod(s) before, 0 after)"},
		{"its own gateway does not answer", replace("own tcp 10.244.2.9 15080 rc=0 t=0", ownTimedOut), k8sSkip,
			"prod-worker-b: the probe's own gateway did not take a connection, so a timeout may be the probe's own network"},
		{"a broken nc proves nothing, not even a refusal", func(f *fakeK8s) {
			f.crossOut = strings.ReplaceAll(f.crossOut, "rc=1 t=3 nc: timed out", "rc=1 t=0 nc: bad option")
			replace("own tcp 10.244.2.9 15080 rc=0 t=0", "own tcp 10.244.2.9 15080 rc=1 t=0 nc: bad option")(f)
		}, k8sSkip, "prod-worker-b: 15080/tcp, 53/tcp not tried$"},
		{"a try that printed no exit code did not run", replace("peer udp 10.244.3.4 53 rc=1 "+udpTimedOut, "peer udp 10.244.3.4 53 no-nslookup"), k8sSkip,
			"prod-worker-b: 53/udp not tried"},
		{"a missing try did not run", replace(tcp53+"\n", ""), k8sSkip, "prod-worker-b: 53/tcp not tried"},
		{"a garbled try did not run", replace(tcp53, "peer tcp 10.244.3.4 53 rc=x t=3"), k8sSkip, "53/tcp not tried"},
		{"no time on a TCP try", replace(tcp53, "peer tcp 10.244.3.4 53 rc=1"), k8sSkip, "53/tcp not tried"},
		{"its own DNS server is no worker's", replace("self 10.244.2.9", "self 10.96.0.10"), k8sSkip,
			`not proven: the probe sandbox's DNS server ("10.96.0.10") is no worker's gateway address`},
		{"no nc in the image", func(f *fakeK8s) { f.crossOut = "self 10.244.2.9\nno-nc\n" }, k8sSkip, "has no nc"},
		{"the probe sandbox fails", func(f *fakeK8s) { f.crossErr = errors.New("503 no capacity") }, k8sSkip,
			"not proven: the probe sandbox did not run: 503 no capacity"},
		{"the probe sandbox cannot be made", func(f *fakeK8s) { f.probeErrs = map[string]error{"docker": errors.New("503 no capacity")} }, k8sSkip,
			"not proven: the probe sandbox did not run: 503 no capacity$"},
		{"the first runtime is refused by the create policy", func(f *fakeK8s) {
			f.probeErrs = map[string]error{"docker": errors.New(`create refused: policy rule "runtimes" allows gvisor`)}
		}, k8sPass, "no answer from prod-worker-b"},
		{"the first runtime's pool is sealed", func(f *fakeK8s) {
			f.probeErrs = map[string]error{"docker": errK8sProbeSealed}
		}, k8sPass, "no answer from prod-worker-b"},
		{"every runtime is refused or sealed", func(f *fakeK8s) {
			f.probeErrs = map[string]error{"docker": errors.New(`policy rule "runtimes"`), "gvisor": errK8sProbeSealed}
		}, k8sSkip, "not proven: no runtime could be probed"},
		{"the sandbox pods cannot be read", func(f *fakeK8s) { f.sandboxPods = nil }, k8sSkip, "not proven: the sandbox pods could not be read: forbidden"},
		{"nor after the probe", func(f *fakeK8s) { f.sandboxPods = []string{f.sandboxPods[0], "{"} }, k8sSkip,
			"not proven: the sandbox pods could not be read after the probe: kubectl output"},
		{"the AerolNodes cannot be read", func(f *fakeK8s) { f.aerolNodes = "" }, k8sPass, "no answer from prod-worker-b"},
		{"nor parsed", func(f *fakeK8s) { f.aerolNodes = "{" }, k8sPass, "no answer from prod-worker-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, pm, policies := crossFixture(t)
			if tc.change != nil {
				tc.change(f)
			}
			got := k8sCrossWorkerGateways(context.Background(), f.env(), k8sCrossOpts, pm, policies, nil)
			if got.Name != k8sRuleCrossGateway || got.Result != tc.result || !strings.Contains(got.Detail+"$", tc.want) {
				t.Fatalf("got %s %q\nwant %s containing %q", got.Result, got.Detail, tc.result, tc.want)
			}
			crossAllReleased(t, f)
		})
	}
}

// crossAllReleased fails unless every probe sandbox the check made was
// released, each once.
func crossAllReleased(t *testing.T, f *fakeK8s) {
	t.Helper()
	made := map[string]int{}
	for _, pod := range f.released {
		made[pod]++
	}
	for i := 1; i <= f.made; i++ {
		if pod := fmt.Sprintf("probe-%d", i); made[pod] != 1 {
			t.Errorf("%s released %d time(s), want once (released: %v)", pod, made[pod], f.released)
		}
	}
	if len(f.released) != f.made {
		t.Errorf("released %v, but %d made", f.released, f.made)
	}
}

// On a cluster where no other worker runs a sandbox, verify makes a second
// probe sandbox on another worker, in another zone when the workers span
// two, and holds it through the probe, so the wall can be proven; it
// deletes both on every path. Where another worker already runs a sandbox,
// it makes none. No room, or nowhere else to put it, is "not proven" with
// the reason.
func TestK8sCrossWorkerGatewaysSecondProbe(t *testing.T) {
	const passB = "no answer from prod-worker-b (10.244.3.4: 15080/tcp, 53/udp, 53/tcp timed out; 1 sandbox pod(s) before, 1 after, verify's second probe sandbox among them)$"
	idle := func(f *fakeK8s) {
		f.sandboxPods = []string{crossItems(), crossItems(crossSandboxPod("probe-2", "prod-worker-b", "Running", false, false))}
	}
	zones := func(pm *k8sPodModeInstall, a, b string) {
		for i, zone := range []string{a, b} {
			w := &pm.workers[i]
			w.Spec.Containers[0].Env = append(w.Spec.Containers[0].Env, k8sEnvVar{Name: k8sZoneEnv, Value: zone})
		}
	}
	for _, tc := range []struct {
		name     string
		change   func(f *fakeK8s, pm *k8sPodModeInstall)
		result   string
		want     string   // in the detail; a trailing $ marks its end
		holds    []string // the sandboxes asked for
		released []string // in order
	}{
		{"an idle cluster gets a second probe sandbox, and passes", func(f *fakeK8s, _ *k8sPodModeInstall) { idle(f) }, k8sPass,
			"a probe sandbox on prod-worker-a reached its own gateway (10.244.2.9:15080); " + passB,
			[]string{"docker alpine:3.20", "docker alpine:3.20"}, []string{"probe-2", "probe-1"}},
		{"in another zone than the probe's", func(f *fakeK8s, pm *k8sPodModeInstall) { idle(f); zones(pm, "us-east-1a", "us-east-1b") }, k8sPass, passB,
			[]string{"docker alpine:3.20", "docker alpine:3.20 us-east-1b"}, []string{"probe-2", "probe-1"}},
		{"of the runtime the probe could use", func(f *fakeK8s, _ *k8sPodModeInstall) {
			idle(f)
			f.probeErrs = map[string]error{"docker": errors.New(`create refused: policy rule "runtimes" allows gvisor`)}
		}, k8sPass, passB, []string{"docker alpine:3.20", "gvisor alpine:3.20", "gvisor alpine:3.20"}, []string{"probe-2", "probe-1"}},
		{"its pod counts though the warm pool made it", func(f *fakeK8s, _ *k8sPodModeInstall) {
			f.sandboxPods = []string{crossItems(), crossItems(crossSandboxPod("probe-2", "prod-worker-b", "Running", true, false),
				crossSandboxPod("aerolvm-park-1-0", "prod-worker-b", "Running", true, false))}
		}, k8sPass, passB, nil, []string{"probe-2", "probe-1"}},
		{"the probe's own worker is the only busy one", func(f *fakeK8s, _ *k8sPodModeInstall) {
			a := crossSandboxPod("sb-a1-0", "prod-worker-a", "Running", false, false)
			f.sandboxPods = []string{crossItems(a), crossItems(a, crossSandboxPod("probe-2", "prod-worker-b", "Running", false, false))}
		}, k8sPass, passB, []string{"docker alpine:3.20", "docker alpine:3.20"}, []string{"probe-2", "probe-1"}},
		{"a busy cluster uses the sandbox there", nil, k8sPass,
			"no answer from prod-worker-b (10.244.3.4: 15080/tcp, 53/udp, 53/tcp timed out; 1 sandbox pod(s) before, 1 after)$",
			[]string{"docker alpine:3.20"}, []string{"probe-1"}},
		{"no room for it", func(f *fakeK8s, _ *k8sPodModeInstall) {
			idle(f)
			f.secondErr = errors.New("api 429: sandbox quota reached (2 of 2)")
		}, k8sSkip, "; verify's second probe sandbox, for another worker, could not be made: api 429: sandbox quota reached (2 of 2). Run verify again while another worker runs a sandbox$",
			nil, []string{"probe-1"}},
		{"it lands on the probe's own worker once, then on another", func(f *fakeK8s, _ *k8sPodModeInstall) {
			f.heldOn = map[string]string{"probe-1": "prod-worker-a", "probe-2": "prod-worker-a", "probe-3": "prod-worker-b"}
			f.sandboxPods = []string{crossItems(), crossItems(crossSandboxPod("probe-3", "prod-worker-b", "Running", false, false))}
		}, k8sPass, "1 sandbox pod(s) before, 1 after, verify's second probe sandbox among them)$", nil, []string{"probe-2", "probe-3", "probe-1"}},
		{"it lands on the probe's own worker each time", func(f *fakeK8s, _ *k8sPodModeInstall) {
			idle(f)
			f.heldOn = map[string]string{"probe-1": "prod-worker-a", "probe-2": "prod-worker-a", "probe-3": "prod-worker-a"}
		}, k8sSkip, "; verify's second probe sandbox landed on prod-worker-a, the probe's own worker, 2 time(s): all workers share one zone, so verify cannot place it on another. Run verify again",
			nil, []string{"probe-2", "probe-3", "probe-1"}},
		{"a zoned landing on the probe's own worker falls back to no zone", func(f *fakeK8s, pm *k8sPodModeInstall) {
			zones(pm, "us-east-1a", "us-east-1b")
			f.heldOn = map[string]string{"probe-1": "prod-worker-a", "probe-2": "prod-worker-a", "probe-3": "prod-worker-b"}
			f.sandboxPods = []string{crossItems(), crossItems(crossSandboxPod("probe-3", "prod-worker-b", "Running", false, false))}
		}, k8sPass, "1 sandbox pod(s) before, 1 after, verify's second probe sandbox among them)$",
			[]string{"docker alpine:3.20", "docker alpine:3.20 us-east-1b", "docker alpine:3.20"}, []string{"probe-2", "probe-3", "probe-1"}},
		{"it lands on the probe's own worker, zoned and then not", func(f *fakeK8s, pm *k8sPodModeInstall) {
			idle(f)
			zones(pm, "us-east-1a", "us-east-1b")
			f.heldOn = map[string]string{"probe-1": "prod-worker-a", "probe-2": "prod-worker-a", "probe-3": "prod-worker-a"}
		}, k8sSkip, "; verify's second probe sandbox landed on prod-worker-a, the probe's own worker, 2 time(s): the zone verify chose for it did not keep it off that worker. Run verify again",
			[]string{"docker alpine:3.20", "docker alpine:3.20 us-east-1b", "docker alpine:3.20"}, []string{"probe-2", "probe-3", "probe-1"}},
		{"no zone whose workers do not offer the probe's runtime", func(f *fakeK8s, pm *k8sPodModeInstall) {
			idle(f)
			zones(pm, "us-east-1a", "us-east-1b")
			for i, e := range pm.workers[1].Spec.Containers[0].Env {
				if e.Name == "SB_KUBEPOD_RUNTIME_CLASSES" {
					pm.workers[1].Spec.Containers[0].Env[i].Value = "gvisor=gvisor"
				}
			}
		}, k8sPass, passB, []string{"docker alpine:3.20", "docker alpine:3.20"}, []string{"probe-2", "probe-1"}},
		{"its worker cannot be read", func(f *fakeK8s, _ *k8sPodModeInstall) { idle(f); delete(f.heldOn, "probe-2") }, k8sSkip,
			`; verify's second probe sandbox was made, but its worker could not be read, so it was deleted: Error from server (NotFound): pods "probe-2" not found. Run verify again`,
			nil, []string{"probe-2", "probe-1"}},
		{"its pod has no worker label", func(f *fakeK8s, _ *k8sPodModeInstall) { idle(f); f.heldOn["probe-2"] = "" }, k8sSkip,
			"its worker could not be read, so it was deleted: pod probe-2 has no aerolvm.io/node label", nil, []string{"probe-2", "probe-1"}},
		{"the probe's worker cannot be read", func(f *fakeK8s, _ *k8sPodModeInstall) { idle(f); f.heldOn = nil }, k8sSkip,
			`; verify could not tell which worker its probe sandbox runs on, so it made no second one: Error from server (NotFound): pods "probe-1" not found. Run verify again`,
			[]string{"docker alpine:3.20"}, []string{"probe-1"}},
		{"the pods cannot be read once it runs", func(f *fakeK8s, _ *k8sPodModeInstall) { f.sandboxPods = []string{crossItems(), "{"} }, k8sSkip,
			"not proven: the sandbox pods could not be read with verify's second probe sandbox: kubectl output", nil, []string{"probe-2", "probe-1"}},
		{"Ctrl-C while the probe runs", func(f *fakeK8s, _ *k8sPodModeInstall) { idle(f); f.crossErr = context.Canceled }, k8sSkip,
			"not proven: the probe sandbox did not run: context canceled$", nil, []string{"probe-2", "probe-1"}},
		{"the pods cannot be read after the probe", func(f *fakeK8s, _ *k8sPodModeInstall) {
			idle(f)
			f.sandboxPods = append(f.sandboxPods, "{")
		}, k8sSkip, "not proven: the sandbox pods could not be read after the probe: kubectl output", nil, []string{"probe-2", "probe-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, pm, policies := crossFixture(t)
			if tc.change != nil {
				tc.change(f, pm)
			}
			got := k8sCrossWorkerGateways(context.Background(), f.env(), k8sCrossOpts, pm, policies, nil)
			if got.Result != tc.result || !strings.Contains(got.Detail+"$", tc.want) {
				t.Fatalf("got %s %q\nwant %s containing %q", got.Result, got.Detail, tc.result, tc.want)
			}
			if tc.holds != nil && !slices.Equal(f.holds, tc.holds) {
				t.Errorf("holds %q, want %q", f.holds, tc.holds)
			}
			if !slices.Equal(f.released, tc.released) {
				t.Errorf("released %v, want %v", f.released, tc.released)
			}
			crossAllReleased(t, f)
		})
	}
}

// A sandbox's worker is its pod's aerolvm.io/node label, read by the pod's
// name; anything less is an error, never a guess.
func TestK8sPodWorker(t *testing.T) {
	ctx := context.Background()
	f := &fakeK8s{heldOn: map[string]string{"probe-1": "prod-worker-b", "bare": ""}}
	env := f.env()
	if node, err := k8sPodWorker(ctx, env, k8sSandboxNS, "probe-1"); node != "prod-worker-b" || err != nil {
		t.Fatalf("probe-1: %q, %v", node, err)
	}
	for pod, want := range map[string]string{
		"":     "the server named no pod for it",
		"bare": "pod bare has no aerolvm.io/node label",
		"gone": `pods "gone" not found`,
	} {
		if _, err := k8sPodWorker(ctx, env, k8sSandboxNS, pod); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", pod, err, want)
		}
	}
	env.kubectl = func(context.Context, ...string) ([]byte, error) { return []byte("{"), nil }
	if _, err := k8sPodWorker(ctx, env, k8sSandboxNS, "probe-1"); err == nil || !strings.Contains(err.Error(), "kubectl output") {
		t.Errorf("not JSON: %v", err)
	}
}

// What the probe cannot even start on: one worker, no policies, no gateway
// policy for the other worker, no TCP port to try.
func TestK8sCrossWorkerGatewaysSetup(t *testing.T) {
	f, pm, policies := crossFixture(t)
	ctx := context.Background()
	one := *pm
	one.workers = pm.workers[:1]
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, &one, policies, nil); got.Result != k8sSkip || !strings.Contains(got.Detail, "1 pod-mode worker(s)") {
		t.Errorf("one worker: %+v", got)
	}
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, pm, nil, errors.New("forbidden")); got.Result != k8sSkip || !strings.Contains(got.Detail, "NetworkPolicies could not be read, so no worker's sandbox pods can be found: forbidden") {
		t.Errorf("no policies: %+v", got)
	}
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, pm, policies[:1], nil); got.Result != k8sSkip || !strings.Contains(got.Detail, "prod-worker-b: no prod-worker-b-gateway policy selects its sandbox pods") {
		t.Errorf("no policy for b: %+v", got)
	}
	// No gateway policy at all: no sandbox pod is worth reading.
	reads := f.podReads
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, pm, []k8sNetworkPolicy{}, nil); got.Result != k8sSkip || !strings.Contains(got.Detail, "prod-worker-b: no prod-worker-b-gateway policy") || f.podReads != reads {
		t.Errorf("no gateway policies: %+v, %d pod reads", got, f.podReads-reads)
	}
	noTCP := *pm
	noTCP.workers = append([]k8sPod(nil), pm.workers...)
	for i := range noTCP.workers {
		w := noTCP.workers[i]
		w.Spec.Containers = []k8sContainer{w.Spec.Containers[0]}
		noTCP.workers[i] = w
	}
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, &noTCP, policies, nil); got.Result != k8sSkip || !strings.Contains(got.Detail, "no TCP port to try") {
		t.Errorf("no egress ports: %+v", got)
	}
}

// The reads stay small however many sandboxes the cell runs: one of the
// AerolNodes, and two of sandbox pods that ask only for the tried workers'
// pods. A pod counts only for its own worker, even when another worker's
// policy selects it too.
func TestK8sCrossWorkerGatewaysReads(t *testing.T) {
	ctx := context.Background()
	f, pm, policies := crossFixture(t)
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, pm, policies, nil); got.Result != k8sPass {
		t.Fatalf("got %+v", got)
	}
	const nodes = "get aerolnodes -n aerolvm-system -o json"
	read := "get pods -n " + k8sSandboxNS + " -l app.kubernetes.io/component=sandbox,aerolvm.io/node in (prod-worker-b,prod-worker-a) -o json"
	podOf := func(pod string) string { return "get pod " + pod + " -n " + k8sSandboxNS + " -o json" }
	// One busy worker: the probe's own pod is read, to tell it is not that one.
	if want := []string{nodes, read, podOf("probe-1"), read}; !slices.Equal(f.kubectlCalls, want) {
		t.Fatalf("kubectl calls:\n%s\nwant:\n%s", strings.Join(f.kubectlCalls, "\n"), strings.Join(want, "\n"))
	}
	// Two busy workers: one of them is another worker wherever the probe
	// runs, so no pod of its own is read and no second sandbox made.
	f, pm, policies = crossFixture(t)
	f.sandboxPods = []string{crossItems(crossSandboxPod("sb-a1-0", "prod-worker-a", "Running", false, false), crossSandboxPod("sb-b1-0", "prod-worker-b", "Running", false, false))}
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, pm, policies, nil); got.Result != k8sPass || f.made != 1 {
		t.Fatalf("two busy workers: %+v, %d sandbox(es) made", got, f.made)
	}
	if want := []string{nodes, read, read}; !slices.Equal(f.kubectlCalls, want) {
		t.Fatalf("kubectl calls:\n%s\nwant:\n%s", strings.Join(f.kubectlCalls, "\n"), strings.Join(want, "\n"))
	}
	// None busy: the probe's pod and the second's are read once each, and
	// the second's worker is read first, then before and after.
	f, pm, policies = crossFixture(t)
	f.sandboxPods = []string{crossItems(), crossItems(crossSandboxPod("probe-2", "prod-worker-b", "Running", false, false))}
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, pm, policies, nil); got.Result != k8sPass {
		t.Fatalf("idle: %+v", got)
	}
	if want := []string{nodes, read, podOf("probe-1"), podOf("probe-2"), read, read}; !slices.Equal(f.kubectlCalls, want) {
		t.Fatalf("kubectl calls:\n%s\nwant:\n%s", strings.Join(f.kubectlCalls, "\n"), strings.Join(want, "\n"))
	}

	f, pm, policies = crossFixture(t)
	policies[1].Spec.PodSelector = k8sLabelSelector{MatchLabels: map[string]string{k8sComponent: "sandbox"}}
	f.sandboxPods = []string{crossItems(crossSandboxPod("sb-a1-0", "prod-worker-a", "Running", false, false))}
	if got := k8sCrossWorkerGateways(ctx, f.env(), k8sCrossOpts, pm, policies, nil); got.Result != k8sSkip || !strings.Contains(got.Detail, "prod-worker-b: it ran no sandbox pod both before and after (0 sandbox pod(s) before, 0 after)") {
		t.Fatalf("a pod borrowed from another worker: %+v", got)
	}
}

// A large cell: at most k8sCrossMaxWorkers workers are tried, those whose
// AerolNodes report the most sandboxes first, and the rest are named as
// not tried. The probe's own worker is found past the cap too.
func TestK8sCrossWorkerGatewaysCap(t *testing.T) {
	cell := func(t *testing.T, self string) *fakeK8s {
		t.Helper()
		f := goodK8s()
		f.aerolNodes = crossAerolNodes(map[string]int{"w-20": 3, "w-12": 1, "w-11": 0})
		f.sandboxPods = []string{crossItems(crossSandboxPod("sb-20-0", "w-20", "Running", false, false))}
		f.crossOut = fmt.Sprintf("self %s\nown tcp %s 15080 rc=0 t=0\n", self, self)
		f.heldOn = map[string]string{"probe-1": "w-" + self[strings.LastIndex(self, ".")+1:]}
		for i := 10; i < 21; i++ {
			ip := fmt.Sprintf("10.244.0.%d", i)
			f.crossOut += fmt.Sprintf("peer tcp %s 15080 rc=1 t=3\npeer udp %s 53 rc=1 ;; connection timed out\npeer tcp %s 53 rc=1 t=3\n", ip, ip, ip)
		}
		return f
	}
	var workers, policies []string
	for i := 10; i < 21; i++ {
		node := fmt.Sprintf("w-%02d", i)
		workers, policies = append(workers, crossWorker(node, fmt.Sprintf("10.244.0.%d", i))), append(policies, crossPolicy(node))
	}
	var list k8sPodList
	var npl k8sNetworkPolicyList
	if json.Unmarshal([]byte(crossItems(workers...)), &list) != nil || json.Unmarshal([]byte(crossItems(policies...)), &npl) != nil {
		t.Fatal("fixture")
	}
	run := func(f *fakeK8s) k8sCheck {
		return k8sCrossWorkerGateways(context.Background(), f.env(), k8sCrossOpts, k8sPodModeOf(list.Items), npl.Items, nil)
	}

	f := cell(t, "10.244.0.10")
	got := run(f)
	if got.Result != k8sPass || !strings.Contains(got.Detail, "a probe sandbox on w-10 ") || !strings.Contains(got.Detail, "no answer from w-20 ") ||
		!strings.Contains(got.Detail, "2 more worker(s) not tried (verify tries 9)") {
		t.Fatalf("cap: %+v", got)
	}
	// The command and the pod reads name the busiest first, and no worker
	// past the cap.
	cmd := f.commands[len(f.commands)-1]
	if !strings.Contains(cmd, "for x in 10.244.0.20:15080:tcp 10.244.0.20:53:udp 10.244.0.20:53:tcp 10.244.0.12:15080:tcp") || strings.Contains(cmd, "10.244.0.19:") || strings.Contains(cmd, "10.244.0.18:") {
		t.Fatalf("targets: %s", cmd)
	}
	if want := "aerolvm.io/node in (w-20,w-12,w-10,w-11,w-13,w-14,w-15,w-16,w-17) -o json"; !strings.HasSuffix(f.kubectlCalls[1], want) {
		t.Fatalf("pod read %q, want it to end %q", f.kubectlCalls[1], want)
	}

	// Its own worker is past the cap: nine others are tried.
	if got := run(cell(t, "10.244.0.19")); got.Result != k8sPass || !strings.Contains(got.Detail, "a probe sandbox on w-19 reached its own gateway (10.244.0.19:15080)") ||
		!strings.Contains(got.Detail, "1 more worker(s) not tried (verify tries 9)") {
		t.Fatalf("own worker past the cap: %+v", got)
	}

	// Without the AerolNodes, by name: the one busy worker is past the cap.
	f = cell(t, "10.244.0.10")
	f.aerolNodes, f.secondErr = "", errors.New("quota")
	if got := run(f); got.Result != k8sSkip ||
		!strings.Contains(got.Detail, "2 more worker(s) not tried (verify tries 9; the AerolNodes could not be read (forbidden), so it picked them by name); verify's second probe sandbox, for another worker, could not be made: quota. Run verify again") {
		t.Fatalf("no AerolNodes: %+v", got)
	}
	// Then verify's second probe sandbox lands past the cap too: its
	// worker is tried, ahead of the rest.
	f = cell(t, "10.244.0.10")
	f.aerolNodes = ""
	f.heldOn = map[string]string{"probe-1": "w-10", "probe-2": "w-19"}
	f.sandboxPods = append(f.sandboxPods, crossItems(crossSandboxPod("probe-2", "w-19", "Running", false, false)))
	if got := run(f); got.Result != k8sPass || !strings.Contains(got.Detail, "no answer from w-19 (10.244.0.19: 15080/tcp, 53/udp, 53/tcp timed out; 1 sandbox pod(s) before, 1 after, verify's second probe sandbox among them)") ||
		!strings.Contains(got.Detail, "2 more worker(s) not tried") || !strings.HasSuffix(f.kubectlCalls[len(f.kubectlCalls)-1], "aerolvm.io/node in (w-19,w-10,w-11,w-12,w-13,w-14,w-15,w-16,w-17) -o json") {
		t.Fatalf("second probe past the cap: %+v\n%s", got, strings.Join(f.kubectlCalls, "\n"))
	}
	crossAllReleased(t, f)
}

// The probe's command is a shell script the sandbox's sh must take: its
// marker first, its own gateway's proxy port, each target once.
func TestK8sCrossCommand(t *testing.T) {
	cmd := k8sCrossCommand(15080, []string{"10.0.0.1:15080:tcp", "10.0.0.1:53:udp"})
	if !strings.HasPrefix(cmd, ": "+k8sCrossMarker+"\n") || !strings.Contains(cmd, `tcp own "$self" 15080 &`) ||
		!strings.Contains(cmd, "for x in 10.0.0.1:15080:tcp 10.0.0.1:53:udp; do") || !strings.Contains(cmd, "b nc -z -w 3 ") || !strings.Contains(cmd, "timeout 8 ") {
		t.Fatalf("command:\n%s", cmd)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if out, err := exec.Command(sh, "-n", "-c", cmd).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s", err, out)
	}
}

func TestK8sParseCrossLine(t *testing.T) {
	for line, want := range map[string]k8sCrossTry{
		"peer tcp 1.2.3.4 15080 rc=0 t=0":         k8sTryAnswered,
		"peer tcp 1.2.3.4 15080 rc=1 t=3":         k8sTryTimedOut,
		"peer tcp 1.2.3.4 15080 rc=1 t=1":         k8sTryFailed,
		"peer tcp 1.2.3.4 15080 rc=1 t=1 refused": k8sTryRefused,
		"peer tcp 1.2.3.4 15080 rc=1 t=3 nc: can't connect to remote host (1.2.3.4): Connection refused": k8sTryRefused,
		"peer udp 1.2.3.4 53 rc=1 timed out":                                         k8sTryTimedOut,
		"peer udp 1.2.3.4 53 rc=0 Server: 1.2.3.4":                                   k8sTryAnswered,
		"peer udp 1.2.3.4 53 rc=1 ** server can't find x.invalid: REFUSED":           k8sTryAnswered,
		"peer udp 1.2.3.4 53 rc=1 nslookup: read: Connection refused":                k8sTryRefused,
		"peer udp 1.2.3.4 53 rc=1 nslookup: write to '1.2.3.4': Network unreachable": k8sTryFailed,
		"peer udp 1.2.3.4 53 no-nslookup":                                            k8sTryNotRun,
		"peer udp 1.2.3.4 53 rc=143":                                                 k8sTryTimedOut,
		"peer udp 1.2.3.4 53 rc=124 Terminated":                                      k8sTryTimedOut,
		"peer tcp 1.2.3.4 15080 rc=1 x=3":                                            k8sTryNotRun,
		"peer sctp 1.2.3.4 15080 rc=1":                                               k8sTryNotRun,
	} {
		l, ok := k8sParseCrossLine(line)
		if !ok || l.try != want {
			t.Errorf("%q: %+v %v, want %v", line, l, ok, want)
		}
	}
	for _, line := range []string{"", "self 1.2.3.4", "other tcp 1.2.3.4 15080 rc=0 t=0", "peer tcp 1.2.3.4 port rc=0 t=0"} {
		if _, ok := k8sParseCrossLine(line); ok {
			t.Errorf("%q parsed", line)
		}
	}
}

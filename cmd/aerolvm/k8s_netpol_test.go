package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The NetworkPolicy probe (#2776), on the probe fake (k8s_probe_test.go):
// the target Service is 10.43.7.7, the listener's port 40123
// (pfShortWaits pins it), the pod allowed out reaches the listener (TCP,
// then no TLS: the listener speaks none), and the plugin drops the pod
// under the deny-all policy.
const (
	pfNetpolNS      = pfProbeNS + "-target"
	pfNetpolIP      = "10.43.7.7"
	pfNetpolPort    = 40123
	pfNetpolTarget  = "10.43.7.7:40123"
	pfNetpolDropped = "no answer from 10.43.7.7:40123 in 5s: something on the way drops the traffic"
	pfNetpolRefused = "10.43.7.7:40123 refused the connection: a firewall refuses it, or nothing listens there"
	pfNetpolNoTLS   = "TCP to 10.43.7.7:40123 connects, but TLS fails before a certificate: EOF. Something in the path ends TLS, or the service there does not speak it"
)

func pfNetpolLog(name string) string {
	return "logs -n " + pfProbeNS + " " + name + " -c " + k8sNetpolRole
}

// The issue's cases: a plugin that lets the shut pod through on its last
// try fails the row, which names the settings, and warns with the flag;
// one that drops or refuses it passes. A probe that could not run proves
// nothing, and never fails the row.
func TestK8sPreflightNetpol(t *testing.T) {
	pfShortWaits(t)
	accept := func(_ *k8sRendered, o *k8sPreflightOptions) { o.acceptUnenforcedNP = true }
	// A pod that never ends holds the wait to the probe timeout.
	short := func(_ *k8sRendered, o *k8sPreflightOptions) { o.probeTimeout = 10 * time.Millisecond }
	for _, tc := range []struct {
		name   string
		mod    func(f *probeFake)
		opts   func(*k8sRendered, *k8sPreflightOptions)
		result string
		has    []string
		// noPods: the probe made no dialer pod.
		noPods bool
	}{
		{name: "enforced: the shut pod's traffic is dropped", result: k8sPass,
			has: []string{"could not reach the probe's listener at 10.43.7.7:40123 (its traffic was dropped), and a pod allowed out could"}},
		{name: "enforced: the shut pod is refused at once", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "fail", "tcp", pfNetpolRefused, "")
		}, result: k8sPass, has: []string{"refused at once: the plugin rejects rather than drops"}},
		{name: "not enforced: the shut pod gets through", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "fail", "tls", pfNetpolNoTLS, "")
		}, result: k8sFail, has: []string{"still reached the probe's listener at 10.43.7.7:40123 on its last try", "does not enforce NetworkPolicy",
			`enableNetworkPolicy: "true"`, "Calico, or Cilium", "--disable-network-policy", "flannel", "Or give --accept-unenforced-network-policy"}},
		{name: "not enforced, but accepted", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "ok", "", "TCP and TLS", "")
		}, opts: accept, result: k8sWarn, has: []string{"does not enforce NetworkPolicy", "Accepted with --accept-unenforced-network-policy: the install record notes it"}},
		{name: "enforced, with the flag: still a pass", opts: accept, result: k8sPass, has: []string{"(its traffic was dropped)"}},
		{name: "the open pod is held back too", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolOpen)] = pfDial(pfNetpolTarget, "fail", "tcp", pfNetpolDropped, "")
		}, result: k8sSkip, has: []string{"not proven: the pod allowed out did not reach the probe's listener at 10.43.7.7:40123 either"}},
		{name: "the shut pod gave no report", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = "exec: sandboxd: not found"
		}, result: k8sSkip, has: []string{"not proven: the pod under a deny-all policy: it gave no report (exit code 0): exec: sandboxd: not found"}},
		{name: "the shut pod's dial was of something else", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial("10.43.7.8:40123", "fail", "tcp", pfNetpolDropped, "")
		}, result: k8sSkip, has: []string{"names no dial of 10.43.7.7:40123"}},
		{name: "the shut pod's dial stopped at DNS", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "fail", "dns", "cannot resolve", "")
		}, result: k8sSkip, has: []string{"not proven: the pod under a deny-all policy: cannot resolve"}},
		{name: "the shut pod's log cannot be read", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = "!forbidden"
		}, result: k8sSkip, has: []string{"cannot read its log"}},
		{name: "the shut pod did not end", mod: func(f *probeFake) {
			f.pods[k8sNetpolShut] = pfProbePod{phase: "Running"}
		}, opts: short, result: k8sSkip, has: []string{"its dial did not end in 10ms (pod Running)"}},
		{name: "the shut pod's image cannot be pulled", mod: func(f *probeFake) {
			f.pods[k8sNetpolShut] = pfProbePod{phase: "Pending", wait: map[string]string{k8sNetpolRole: "ImagePullBackOff"}}
		}, result: k8sSkip, has: []string{"its image cannot be pulled"}},
		{name: "no node took the shut pod", mod: func(f *probeFake) {
			f.pods[k8sNetpolShut] = pfProbePod{phase: "Pending", unscheduled: "0/3 nodes are available"}
		}, opts: short, result: k8sSkip, has: []string{"no node took its pod: 0/3 nodes are available"}},
		{name: "the target namespace is refused", mod: func(f *probeFake) {
			// The fake keys a List by its first item.
			f.refuse["Namespace/"+pfNetpolNS] = "namespaces is forbidden"
		}, result: k8sSkip, has: []string{"not proven: cannot make its target namespace " + pfNetpolNS, "Preflight needs create on namespaces, services and networkpolicies"}, noPods: true},
		{name: "the target namespace gets no ServiceAccount", mod: func(f *probeFake) {
			f.kube["get serviceaccount default -n "+pfNetpolNS+" -o name"] = "!forbidden"
		}, result: k8sSkip, has: []string{"cannot read ServiceAccount default in namespace " + pfNetpolNS}, noPods: true},
		{name: "the listener pod is refused", mod: func(f *probeFake) {
			f.refuse["Pod/"+k8sNetpolTarget] = "admission webhook denied the request"
		}, result: k8sSkip, has: []string{"the cluster refused its target pod: admission webhook denied the request"}, noPods: true},
		{name: "the target Service cannot be read", mod: func(f *probeFake) {
			f.kube["get service "+k8sNetpolTarget+" -n "+pfNetpolNS+" -o jsonpath={.spec.clusterIP}"] = "!forbidden"
		}, result: k8sSkip, has: []string{"cannot read its target Service's address: forbidden"}, noPods: true},
		{name: "the target Service has no cluster IP", mod: func(f *probeFake) {
			f.kube["get service "+k8sNetpolTarget+" -n "+pfNetpolNS+" -o jsonpath={.spec.clusterIP}"] = "None"
		}, result: k8sSkip, has: []string{`its target Service has no cluster IP ("None")`}, noPods: true},
		{name: "the dialers' policies are refused", mod: func(f *probeFake) {
			f.refuse["Namespace/aerolvm-netpol-deny"] = "networkpolicies.networking.k8s.io is forbidden"
		}, result: k8sSkip, has: []string{"cannot make its NetworkPolicies in namespace " + pfProbeNS, "Preflight needs create on networkpolicies there"}, noPods: true},
		{name: "the target is ready on the third read", mod: func(f *probeFake) { f.sliceReadyAt = 3 },
			result: k8sPass, has: []string{"(its traffic was dropped)"}},
		{name: "the target never gets a ready endpoint", mod: func(f *probeFake) { f.sliceReadyAt = 0 }, opts: short,
			result: k8sSkip, has: []string{"not proven: its target pod did not take connections in 10ms (pod Ready, but its Service has no ready endpoint yet)"}, noPods: true},
		{name: "the target pod is never Ready", mod: func(f *probeFake) { f.listenerUnready = true }, opts: short,
			result: k8sSkip, has: []string{"its target pod did not take connections in 10ms (pod Running, not Ready)"}, noPods: true},
		{name: "no node takes the target pod", mod: func(f *probeFake) {
			f.listener = pfProbePod{phase: "Pending", unscheduled: "0/3 nodes are available"}
		}, opts: short, result: k8sSkip, has: []string{"did not take connections in 10ms (pod Pending: 0/3 nodes are available)"}, noPods: true},
		{name: "the target pod cannot pull its image", mod: func(f *probeFake) {
			f.listener = pfProbePod{phase: "Pending", wait: map[string]string{"listen": "ImagePullBackOff"}}
		}, result: k8sSkip, has: []string{"its target pod's image cannot be pulled: ImagePullBackOff for the image"}, noPods: true},
		{name: "the target pod ended", mod: func(f *probeFake) { f.listener = pfProbePod{phase: "Failed"} },
			result: k8sSkip, has: []string{"its target pod ended (Failed) before it took connections"}, noPods: true},
		{name: "the target pod cannot be read", mod: func(f *probeFake) {
			f.kube["get pods -n "+pfNetpolNS+" -o json"] = "!forbidden"
		}, result: k8sSkip, has: []string{"cannot read its target pod: forbidden. Preflight needs list on pods in namespace " + pfNetpolNS}, noPods: true},
		{name: "the target pod list is not JSON", mod: func(f *probeFake) {
			f.kube["get pods -n "+pfNetpolNS+" -o json"] = "nope"
		}, result: k8sSkip, has: []string{"cannot read its target pod: invalid character"}, noPods: true},
		{name: "the target's EndpointSlices cannot be read", mod: func(f *probeFake) {
			f.kube["get endpointslices -n "+pfNetpolNS+" -l kubernetes.io/service-name="+k8sNetpolTarget+" -o json"] = "!forbidden"
		}, result: k8sSkip, has: []string{"cannot read its target Service's EndpointSlices: forbidden. Preflight needs list on endpointslices in namespace " + pfNetpolNS}, noPods: true},
		{name: "an endpoint with no ready field is ready", mod: func(f *probeFake) {
			f.kube["get endpointslices -n "+pfNetpolNS+" -l kubernetes.io/service-name="+k8sNetpolTarget+" -o json"] = `{"items":[{"endpoints":[{"addresses":["10.42.1.9"],"conditions":{}}]}]}`
		}, result: k8sPass, has: []string{"(its traffic was dropped)"}},
		// The shut pod got through 3 times, then was refused twice: the
		// listener had ended. Its refusal proves nothing.
		{name: "the listener ended mid-run", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "fail", "tcp", pfNetpolRefused, "")
			f.listenerAfter = &pfProbePod{phase: "Failed"}
		}, result: k8sSkip, has: []string{"not proven: the probe's listener was not up for the whole run (it is Failed), so the pod under a deny-all policy being held back proves nothing"}},
		{name: "the listener restarted mid-run", mod: func(f *probeFake) { f.listenerAfter = &pfProbePod{phase: "Running", restarts: 1} },
			result: k8sSkip, has: []string{"(its container restarted (restart count 1))"}},
		{name: "the listener is no longer Ready", mod: func(f *probeFake) { f.listenerAfter = &pfProbePod{phase: "Running", notReady: true} },
			result: k8sSkip, has: []string{"(it is no longer Ready)"}},
		{name: "the listener ended, but the shut pod got through: still a failure", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "fail", "tls", pfNetpolNoTLS, "")
			f.listenerAfter = &pfProbePod{phase: "Failed"}
		}, result: k8sFail, has: []string{"still reached the probe's listener"}},
		{name: "a dialer pod is refused", mod: func(f *probeFake) {
			f.refuse["Pod/"+k8sNetpolShut] = "admission webhook denied the request"
		}, result: k8sSkip, has: []string{"the cluster refused its pod netpol-shut: admission webhook denied the request"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProbeFake()
			if tc.mod != nil {
				tc.mod(f)
			}
			var opts []func(*k8sRendered, *k8sPreflightOptions)
			if tc.opts != nil {
				opts = append(opts, tc.opts)
			}
			checks := f.probe(t, opts...)
			row := pfRow(checks, k8sRuleNetpol)
			if row == nil {
				t.Fatalf("no row %q in:\n%s", k8sRuleNetpol, pfRowsText(checks))
			}
			if row.Result != tc.result {
				t.Errorf("result %s, want %s: %s", row.Result, tc.result, row.Detail)
			}
			for _, w := range tc.has {
				if !strings.Contains(row.Detail, w) {
					t.Errorf("detail lacks %q: %s", w, row.Detail)
				}
			}
			if got := f.created["Pod/"+k8sNetpolOpen] != nil; got == tc.noPods {
				t.Errorf("dialer pods made: %v", got)
			}
			// A probe that could not run never fails another row.
			for _, c := range checks {
				if c.Result == k8sFail && c.Name != k8sRuleNetpol {
					t.Errorf("row %q failed: %s", c.Name, c.Detail)
				}
			}
		})
	}
}

// A plugin that does not enforce, with a listener slow to start (an image
// pull on another node). A shut pod that dials before the Service has a
// ready endpoint is refused at TCP whatever the policy, and stops there;
// the open pod keeps trying and gets through once the listener is up. So
// a dialer made too soon passes a plugin that does not enforce. The fake
// gives the shut pod that refusal when it is made before the Service's
// first ready address. The dialers must wait for it, and the row fails.
func TestK8sPreflightNetpolDialersWaitForTheTarget(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	f.sliceReadyAt = 3
	var order []string
	f.onCreate = func(key string) {
		order = append(order, fmt.Sprintf("%s (slice reads %d)", key, f.slices))
		if key != "Pod/"+k8sNetpolShut {
			return
		}
		if f.targetReady() {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "fail", "tls", pfNetpolNoTLS, "")
		} else {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfNetpolTarget, "fail", "tcp", pfNetpolRefused, "")
		}
	}
	checks := f.probe(t)
	row := pfRow(checks, k8sRuleNetpol)
	if row == nil || row.Result != k8sFail || !strings.Contains(row.Detail, "still reached the probe's listener at "+pfNetpolTarget+" on its last try") {
		t.Fatalf("row %+v, made %v", row, order)
	}
	want := []string{"Pod/" + k8sNetpolShut + " (slice reads 3)", "Pod/" + k8sNetpolOpen + " (slice reads 3)"}
	if got := order[len(order)-2:]; !slices.Equal(got, want) {
		t.Errorf("made %v, want the dialers last, after the third read: %v", order, want)
	}
	// The other probes did not wait for the listener.
	if !slices.Contains(order, "Pod/operator (slice reads 0)") {
		t.Errorf("made %v", order)
	}
}

// What the probe makes: the target (its namespace, Service, ingress policy
// and listener), the dialers' two policies, and the two dialers, on one
// node of the first worker pool.
func TestK8sPreflightNetpolObjects(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	f.probe(t)

	if k8sDigStr(f.created["Namespace/"+pfNetpolNS], "metadata", "labels", k8sProbeLabel) != "true" {
		t.Errorf("target namespace %v: --cleanup must find it", f.created["Namespace/"+pfNetpolNS])
	}
	svc := f.created["Service/"+k8sNetpolTarget]
	ports, _ := k8sDig(svc, "spec", "ports").([]any)
	if k8sDigStr(svc, "metadata", "namespace") != pfNetpolNS || k8sDigStr(svc, "spec", "selector", k8sNetpolLabel) != "target" ||
		len(ports) != 1 || k8sDig(ports[0], "port") != float64(pfNetpolPort) {
		t.Errorf("service %v", svc)
	}
	in := f.created["NetworkPolicy/aerolvm-netpol-target"]
	ingress, _ := k8sDig(in, "spec", "ingress").([]any)
	if k8sDigStr(in, "spec", "podSelector", "matchLabels", k8sNetpolLabel) != "target" || len(ingress) != 1 {
		t.Errorf("target policy %v", in)
	}
	listener := f.created["Pod/"+k8sNetpolTarget]
	lc := k8sTemplateContainer(listener, "containers", "listen")
	if k8sDigStr(listener, "metadata", "namespace") != pfNetpolNS || k8sDigStr(listener, "metadata", "labels", k8sNetpolLabel) != "target" ||
		!strings.Contains(strings.Join(k8sStrings(lc["command"]), " "), "LocalPort => 40123") || k8sDig(lc, "securityContext", "runAsNonRoot") != true ||
		k8sDig(lc, "readinessProbe", "tcpSocket", "port") != float64(pfNetpolPort) ||
		// It outlives the wait for it and the dialers' run: 2×1m+60s+30s.
		k8sDig(listener, "spec", "activeDeadlineSeconds") != float64(210) || !strings.Contains(strings.Join(k8sStrings(lc["command"]), " "), "alarm 210;") {
		t.Errorf("listener %v", listener)
	}

	deny, allow := f.created["NetworkPolicy/aerolvm-netpol-deny"], f.created["NetworkPolicy/aerolvm-netpol-allow"]
	for _, c := range []struct {
		pol  map[string]any
		sel  string
		open bool
	}{{deny, "shut", false}, {allow, "open", true}} {
		if k8sDigStr(c.pol, "metadata", "namespace") != pfProbeNS || k8sDigStr(c.pol, "spec", "podSelector", "matchLabels", k8sNetpolLabel) != c.sel {
			t.Errorf("policy %v", c.pol)
		}
		types, _ := k8sDig(c.pol, "spec", "policyTypes").([]any)
		egress, has := k8sDig(c.pol, "spec", "egress").([]any)
		if len(types) != 1 || types[0] != "Egress" || has != c.open || (c.open && len(egress) != 1) {
			t.Errorf("policy %s: types %v, egress %v", c.sel, types, egress)
		}
	}
	shut, open := f.created["Pod/"+k8sNetpolShut], f.created["Pod/"+k8sNetpolOpen]
	for name, p := range map[string]map[string]any{k8sNetpolShut: shut, k8sNetpolOpen: open} {
		c := k8sTemplateContainer(p, "containers", k8sNetpolRole)
		cmd := k8sStrings(c["command"])
		if len(cmd) != 3 || cmd[0] != "sh" || !strings.Contains(cmd[2], "sandboxd preflight --dial 10.43.7.7:40123 --insecure -o json") || c["env"] != nil {
			t.Errorf("pod %s command %q env %v", name, cmd, c["env"])
		}
		// The first worker pool's placement.
		if k8sDig(p, "spec", "nodeSelector") == nil {
			t.Errorf("pod %s has no nodeSelector: it could land on a virtual node", name)
		}
	}
	terms, _ := k8sDig(open, "spec", "affinity", "podAffinity", "requiredDuringSchedulingIgnoredDuringExecution").([]any)
	if len(terms) != 1 || k8sDigStr(terms[0], "topologyKey") != "kubernetes.io/hostname" || k8sDigStr(terms[0], "labelSelector", "matchLabels", k8sNetpolLabel) != "shut" {
		t.Errorf("the open pod does not follow the shut one to its node: %v", k8sDig(open, "spec", "affinity"))
	}
	if k8sDig(shut, "spec", "affinity") != nil {
		t.Errorf("the shut pod has an affinity: %v", k8sDig(shut, "spec", "affinity"))
	}
}

// Each dialer retries: the shut pod until two tries in a row are held
// back at TCP, the open one until a try gets through, every 5 seconds, 12
// times at most.
func TestK8sNetpolDialScript(t *testing.T) {
	shut, open := k8sNetpolDialScript("10.0.0.1:40000", true), k8sNetpolDialScript("10.0.0.1:40000", false)
	for _, s := range []string{shut, open} {
		if !strings.Contains(s, "sleep 5; i=$((i+1)); out=$(sandboxd preflight --dial 10.0.0.1:40000 --insecure -o json)") || !strings.Contains(s, `[ "$i" -ge 12 ] && break`) ||
			!strings.HasSuffix(s, `printf '%s\n' "$out"`) {
			t.Errorf("script %s", s)
		}
	}
	if !strings.Contains(shut, `case "$out" in *'"tcp"'*) h=$((h+1)); [ "$h" -ge 2 ] && break ;; *) h=0 ;; esac`) {
		t.Errorf("shut %s", shut)
	}
	if !strings.Contains(open, `case "$out" in *'"tcp"'*|*'"dns"'*) ;; *) break ;; esac`) {
		t.Errorf("open %s", open)
	}
	if p := k8sNetpolPlace(&k8sRendered{}); p.nodeSelector != nil || p.tolerations != nil {
		t.Error("no worker pool, no placement")
	}
}

// The listener's port is a random high one.
func TestK8sNetpolPort(t *testing.T) {
	for i := 0; i < 50; i++ {
		if p := k8sNetpolPort(); p < 20000 || p >= 60000 {
			t.Fatalf("port %d", p)
		}
	}
}

// Pod mode runs no NetworkPolicy probe: verify's probe sandbox tests the
// sandbox pods' policies there.
func TestK8sPreflightNetpolNotInPodMode(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	checks := f.probe(t, func(r *k8sRendered, _ *k8sPreflightOptions) { r.podMode = true })
	if row := pfRow(checks, k8sRuleNetpol); row != nil || f.created["Pod/"+k8sNetpolShut] != nil || f.created["Namespace/"+pfNetpolNS] != nil {
		t.Fatalf("pod mode ran the NetworkPolicy probe: %+v", row)
	}
}

// The target namespace is deleted at the end; one that cannot be is named.
func TestK8sPreflightNetpolRemove(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	f.kube["delete namespace "+pfNetpolNS+" --wait=false --ignore-not-found"] = "!forbidden"
	checks := f.probe(t)
	if row := pfRow(checks, k8sProbeLeft); row == nil || row.Result != k8sWarn || !strings.Contains(row.Detail, "namespace "+pfNetpolNS+" is left: forbidden") {
		t.Fatalf("%+v", row)
	}
}

// The row's own cases that the probe fake does not reach.
func TestK8sNetpolCheck(t *testing.T) {
	ok := &k8sNetpolDial{outcome: k8sNetpolConnected}
	if c := k8sNetpolCheck(k8sNetpolRun{target: pfNetpolTarget}, nil, ok, false); c.Result != k8sSkip || !strings.Contains(c.Detail, "its dialer pods did not run") {
		t.Errorf("%+v", c)
	}
	if c := k8sNetpolCheck(k8sNetpolRun{target: pfNetpolTarget}, ok, nil, false); c.Result != k8sSkip {
		t.Errorf("%+v", c)
	}
}

// The read's own cases: the list failed, or the pod is gone.
func TestK8sNetpolRead(t *testing.T) {
	o := k8sPreflightOptions{probeNS: pfProbeNS}
	p := k8sProbePod{name: k8sNetpolShut}
	if d := k8sNetpolRead(context.Background(), k8sEnv{}, o, pfNetpolTarget, p, k8sProbePods{err: errors.New("forbidden")}); d.outcome != k8sNetpolUnknown || !strings.Contains(d.detail, "cannot list the pods") {
		t.Errorf("%+v", d)
	}
	if d := k8sNetpolRead(context.Background(), k8sEnv{}, o, pfNetpolTarget, p, k8sProbePods{}); d.outcome != k8sNetpolUnknown || !strings.Contains(d.detail, "is gone") {
		t.Errorf("%+v", d)
	}
}

// With --no-probes the row says the check did not run, in default mode
// only.
func TestK8sPreflightNetpolNoProbes(t *testing.T) {
	f := newPF()
	row := pfRow(f.run(), k8sRuleNetpol)
	if row == nil || row.Result != k8sSkip || !strings.Contains(row.Detail, "not checked: --no-probes") {
		t.Fatalf("%+v", row)
	}
}

// The install: the dry run's line says what it would do; a warned row
// (--accept-unenforced-network-policy) goes in the install record; and
// only a PASS takes the note off: a SKIP, --no-probes or pod mode (no row)
// proves nothing, and leaves it.
func TestK8sInstallNetpol(t *testing.T) {
	for _, tc := range []struct {
		o    k8sInstallOptions
		want string
	}{
		{k8sInstallOptions{}, "and stop if it does not"},
		{k8sInstallOptions{acceptUnenforcedNP: true}, "and go on if it does not (--accept-unenforced-network-policy), noting that in the install record"},
		{k8sInstallOptions{noProbes: true, acceptUnenforcedNP: true}, "would not check, in the default mode, that the network plugin enforces NetworkPolicy: --no-probes"},
	} {
		if got := k8sNetpolPlan(&tc.o); !strings.Contains(got, tc.want) {
			t.Errorf("%+v: %q", tc.o, got)
		}
	}

	orig := k8sInstallPreflight
	t.Cleanup(func() { k8sInstallPreflight = orig })
	var rows []k8sCheck
	var asked k8sPreflightOptions
	k8sInstallPreflight = func(_ context.Context, _ k8sEnv, po k8sPreflightOptions) []k8sCheck {
		asked = po
		return rows
	}
	var plan, said strings.Builder
	i := &k8sInstaller{o: &k8sInstallOptions{acceptUnenforcedNP: true}, plan: &plan,
		say: func(format string, args ...any) { said.WriteString(format) }, mark: k8sMarker{name: "m", data: map[string]string{}}}
	var applied []string
	i.env = k8sEnv{kubectlIn: func(_ context.Context, stdin []byte, _ ...string) ([]byte, error) {
		applied = append(applied, string(stdin))
		return nil, nil
	}}
	run := func(want int, note string) {
		t.Helper()
		if err := i.preflight(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(applied) != want || i.mark.data["network-policy"] != note {
			t.Fatalf("record %v, applied %d, want %d", i.mark.data, len(applied), want)
		}
	}

	// Not enforced, accepted: noted, and the warnings said.
	rows = []k8sCheck{{Name: k8sRuleNetpol, Result: k8sWarn, Detail: "does not enforce"}, {Name: "another row", Result: k8sWarn, Detail: "only warns"}}
	run(1, k8sNetpolAccepted)
	if !asked.acceptUnenforcedNP || !strings.Contains(applied[0], "accepted with --accept-unenforced-network-policy") {
		t.Fatalf("asked %+v, applied %v", asked, applied)
	}
	// Again: already noted, so nothing is written.
	run(1, k8sNetpolAccepted)
	// A SKIP proves nothing: the note stays.
	rows = []k8sCheck{{Name: k8sRuleNetpol, Result: k8sSkip}}
	run(1, k8sNetpolAccepted)
	// Pod mode, or a preflight with no such row: the note stays.
	rows = nil
	run(1, k8sNetpolAccepted)
	// Enforced now: the note comes off.
	rows = []k8sCheck{{Name: k8sRuleNetpol, Result: k8sPass}}
	run(2, "")
	// Not enforced, not accepted: a failed row stops the install.
	i.o.acceptUnenforcedNP = false
	rows = []k8sCheck{{Name: k8sRuleNetpol, Result: k8sFail, Detail: "does not enforce NetworkPolicy"}}
	if err := i.preflight(context.Background()); err == nil || !strings.Contains(err.Error(), "does not enforce NetworkPolicy") {
		t.Fatalf("%v", err)
	}
	// The dry run names the flag on preflight's line, and prints its own.
	plan.Reset()
	i.o.dryRun, i.o.acceptUnenforcedNP = true, true
	if err := i.preflight(context.Background()); err != nil || !strings.Contains(plan.String(), " --accept-unenforced-network-policy\n") ||
		!strings.Contains(plan.String(), "would check, in the default mode, that the network plugin enforces NetworkPolicy") {
		t.Fatalf("%v %q", err, plan.String())
	}
}

// The wait for the listener reads nothing it has not made, and a Ctrl-C
// ends it with no dialer made.
func TestK8sNetpolWaitTarget(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	if state, why := k8sNetpolTargetState(context.Background(), f.env(), pfNetpolNS); state != "pod not seen yet" || why != "" {
		t.Errorf("before the listener: %q %q", state, why)
	}
	f.created["Pod/"+k8sNetpolTarget] = map[string]any{}
	f.listenerUnready = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := k8sPreflightOptions{probeNS: pfProbeNS, probeTimeout: time.Hour}
	if why := k8sNetpolWaitTarget(ctx, f.env(), o, pfNetpolNS); why != "stopped before its target pod took connections: context canceled" {
		t.Errorf("stopped: %q", why)
	}
}

// The dial loops themselves, run by sh with a sandboxd that answers from a
// list and a sleep that does not wait: how many tries each makes, and the
// report it ends on. One held-back try does not stop the shut pod: a
// listener or a Service not quite up yet refuses one too.
func TestK8sNetpolDialLoops(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	const (
		through = `{"checks":[{"stage":"tls"}]}`
		held    = `{"checks":[{"stage":"tcp"}]}`
		noDNS   = `{"checks":[{"stage":"dns"}]}`
		ok      = `{"ok":true,"checks":[]}`
	)
	eleven := slices.Repeat([]string{through}, 11)
	for _, tc := range []struct {
		name  string
		shut  bool
		seq   []string
		tries int
		last  string
	}{
		{"shut: through 3 times, then held back twice", true, []string{through, through, through, held, held}, 5, held},
		{"shut: a held-back try, then through, starts the count again", true, []string{held, through, held, held}, 4, held},
		{"shut: through on every try", true, []string{through}, 12, through},
		{"shut: held back on its last try only", true, append(eleven, held), 12, held},
		{"open: through on its third try", false, []string{held, noDNS, through}, 3, through},
		{"open: through at once", false, []string{ok}, 1, ok},
		{"open: never through", false, []string{held}, 12, held},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			seq, count := filepath.Join(dir, "seq"), filepath.Join(dir, "count")
			fake := fmt.Sprintf("#!/bin/sh\nn=$(cat %q 2>/dev/null || echo 0); n=$((n+1)); echo \"$n\" > %q\nline=$(sed -n \"${n}p\" %q); [ -n \"$line\" ] || line=$(tail -n 1 %q)\nprintf '%%s\\n' \"$line\"\n", count, count, seq, seq)
			for name, body := range map[string]string{"sandboxd": fake, "sleep": "#!/bin/sh\nexit 0\n", "seq": strings.Join(tc.seq, "\n") + "\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-c", k8sNetpolDialScript("10.0.0.1:40000", tc.shut))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			n, _ := os.ReadFile(count)
			if got := strings.TrimSpace(string(n)); got != fmt.Sprint(tc.tries) || strings.TrimSpace(string(out)) != tc.last {
				t.Errorf("%s tries, last %s; want %d, %s", got, out, tc.tries, tc.last)
			}
		})
	}
}

// The listener read after the run: gone, not Running, or not readable.
func TestK8sNetpolListenerGone(t *testing.T) {
	f := newProbeFake()
	if got := k8sNetpolListenerGone(context.Background(), f.env(), pfNetpolNS); got != "it is gone" {
		t.Errorf("not made: %q", got)
	}
	f.created["Pod/"+k8sNetpolTarget] = map[string]any{}
	if got := k8sNetpolListenerGone(context.Background(), f.env(), pfNetpolNS); got != "" {
		t.Errorf("up: %q", got)
	}
	f.listener = pfProbePod{phase: "Pending"}
	if got := k8sNetpolListenerGone(context.Background(), f.env(), pfNetpolNS); got != "it is Pending" {
		t.Errorf("pending: %q", got)
	}
	f.kube["get pods -n "+pfNetpolNS+" -o json"] = "!forbidden"
	if got := k8sNetpolListenerGone(context.Background(), f.env(), pfNetpolNS); got != "cannot read it after the run: forbidden" {
		t.Errorf("unreadable: %q", got)
	}
}

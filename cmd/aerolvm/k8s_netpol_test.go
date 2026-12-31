package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The NetworkPolicy probe (#2776), on the probe fake (k8s_probe_test.go):
// the Kubernetes API's Service is 10.43.0.1, the pod allowed out reaches
// it, and the plugin drops the pod under the deny-all policy.
const (
	pfAPIService    = "get service kubernetes -n default -o jsonpath={.spec.clusterIP}"
	pfAPIIP         = "10.43.0.1"
	pfAPITarget     = "10.43.0.1:443"
	pfNetpolDropped = "no answer from 10.43.0.1:443 in 5s: something on the way drops the traffic"
	pfNetpolRefused = "10.43.0.1:443 refused the connection: a firewall refuses it, or nothing listens there"
	pfNetpolOK      = "TCP and TLS: a certificate for kubernetes (not checked against a CA)"
)

func pfNetpolLog(name string) string {
	return "logs -n " + pfProbeNS + " " + name + " -c " + k8sNetpolRole
}

// The issue's cases: a plugin that lets the shut pod through fails the
// row, which names the settings, and warns with the flag; one that drops
// or refuses it passes.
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
		// noPods: the probe made no NetworkPolicy pod.
		noPods bool
	}{
		{name: "enforced: the shut pod's traffic is dropped", result: k8sPass,
			has: []string{"could not reach the Kubernetes API at 10.43.0.1:443 (its traffic was dropped), and a pod allowed out could"}},
		{name: "enforced: the shut pod is refused at once", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfAPITarget, "fail", "tcp", pfNetpolRefused, "")
		}, result: k8sPass, has: []string{"refused at once: the plugin rejects rather than drops"}},
		{name: "not enforced: the shut pod gets through", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfAPITarget, "ok", "", pfNetpolOK, pfPeer("kubernetes", "k3s", "api"))
		}, result: k8sFail, has: []string{"still reached the Kubernetes API at 10.43.0.1:443", "does not enforce NetworkPolicy",
			`enableNetworkPolicy: "true"`, "Calico, or Cilium", "--disable-network-policy", "flannel", "Or give --accept-unenforced-network-policy"}},
		{name: "not enforced, but accepted", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfAPITarget, "fail", "tls", "TCP to 10.43.0.1:443 connects, but TLS fails before a certificate", "")
		}, opts: accept, result: k8sWarn, has: []string{"does not enforce NetworkPolicy", "Accepted with --accept-unenforced-network-policy: the install record notes it"}},
		{name: "enforced, with the flag: still a pass", opts: accept, result: k8sPass, has: []string{"(its traffic was dropped)"}},
		{name: "the open pod is held back too", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolOpen)] = pfDial(pfAPITarget, "fail", "tcp", pfNetpolDropped, "")
		}, result: k8sSkip, has: []string{"not proven: the pod allowed out did not reach the Kubernetes API at 10.43.0.1:443 either"}},
		{name: "the shut pod gave no report", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = "exec: sandboxd: not found"
		}, result: k8sSkip, has: []string{"not proven: the pod under a deny-all policy: it gave no report (exit code 0): exec: sandboxd: not found"}},
		{name: "the shut pod's dial was of something else", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial("10.43.0.2:443", "fail", "tcp", pfNetpolDropped, "")
		}, result: k8sSkip, has: []string{"names no dial of 10.43.0.1:443"}},
		{name: "the shut pod's dial stopped at DNS", mod: func(f *probeFake) {
			f.kube[pfNetpolLog(k8sNetpolShut)] = pfDial(pfAPITarget, "fail", "dns", "cannot resolve", "")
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
		{name: "the API's Service cannot be read", mod: func(f *probeFake) {
			f.kube[pfAPIService] = "!forbidden"
		}, result: k8sSkip, has: []string{"not proven: cannot read the Kubernetes API's Service (default/kubernetes)"}, noPods: true},
		{name: "the API's Service has no cluster IP", mod: func(f *probeFake) {
			f.kube[pfAPIService] = "None"
		}, result: k8sSkip, has: []string{`has no cluster IP ("None")`}, noPods: true},
		{name: "the policies are refused", mod: func(f *probeFake) {
			// The fake keys a List by its first item.
			f.refuse["Namespace/aerolvm-netpol-deny"] = "networkpolicies.networking.k8s.io is forbidden"
		}, result: k8sSkip, has: []string{"cannot make its NetworkPolicies in namespace " + pfProbeNS, "is forbidden. Preflight needs create on networkpolicies there"}, noPods: true},
		{name: "a probe pod is refused", mod: func(f *probeFake) {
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
				t.Errorf("NetworkPolicy probe pods made: %v", got)
			}
			// A refused or failed NetworkPolicy probe never fails another row.
			for _, c := range checks {
				if c.Result == k8sFail && c.Name != k8sRuleNetpol {
					t.Errorf("row %q failed: %s", c.Name, c.Detail)
				}
			}
		})
	}
}

// What the probe makes: the two policies, before the pods, and the two
// pods, each with its label, its wait, and its dial.
func TestK8sPreflightNetpolObjects(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	f.probe(t)
	deny, allow := f.created["NetworkPolicy/aerolvm-netpol-deny"], f.created["NetworkPolicy/aerolvm-netpol-allow"]
	if deny == nil || allow == nil {
		t.Fatalf("policies %v %v", deny, allow)
	}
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
	for name, sel := range map[string]string{k8sNetpolOpen: "open", k8sNetpolShut: "shut"} {
		pod := f.created["Pod/"+name]
		if k8sDigStr(pod, "metadata", "labels", k8sNetpolLabel) != sel || k8sDigStr(pod, "metadata", "labels", k8sProbeLabel) != "true" {
			t.Errorf("pod %s labels %v", name, k8sDig(pod, "metadata", "labels"))
		}
		c := k8sTemplateContainer(pod, "containers", k8sNetpolRole)
		cmd := strings.Join(k8sStrings(c["command"]), " ")
		if cmd != "sh -c sleep 15; exec sandboxd preflight --dial 10.43.0.1:443 --insecure -o json" || c["env"] != nil {
			t.Errorf("pod %s command %q env %v", name, cmd, c["env"])
		}
		if k8sDig(c, "securityContext", "runAsNonRoot") != true || k8sDig(c, "securityContext", "allowPrivilegeEscalation") != false {
			t.Errorf("pod %s securityContext %v", name, c["securityContext"])
		}
	}
}

// Pod mode runs no NetworkPolicy probe: verify's probe sandbox tests the
// sandbox pods' policies there.
func TestK8sPreflightNetpolNotInPodMode(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	checks := f.probe(t, func(r *k8sRendered, _ *k8sPreflightOptions) { r.podMode = true })
	if row := pfRow(checks, k8sRuleNetpol); row != nil || f.created["Pod/"+k8sNetpolShut] != nil || f.created["NetworkPolicy/aerolvm-netpol-deny"] != nil {
		t.Fatalf("pod mode ran the NetworkPolicy probe: %+v", row)
	}
}

// The row's own cases that the probe fake does not reach.
func TestK8sNetpolCheck(t *testing.T) {
	ok := &k8sNetpolDial{outcome: k8sNetpolConnected}
	if c := k8sNetpolCheck(pfAPITarget, "", nil, ok, false); c.Result != k8sSkip || !strings.Contains(c.Detail, "its probe pods did not run") {
		t.Errorf("%+v", c)
	}
	if c := k8sNetpolCheck(pfAPITarget, "", ok, nil, false); c.Result != k8sSkip {
		t.Errorf("%+v", c)
	}
}

// The read's own cases: the list failed, or the pod is gone.
func TestK8sNetpolRead(t *testing.T) {
	o := k8sPreflightOptions{probeNS: pfProbeNS}
	p := k8sProbePod{name: k8sNetpolShut}
	if d := k8sNetpolRead(context.Background(), k8sEnv{}, o, pfAPITarget, p, k8sProbePods{err: errors.New("forbidden")}); d.outcome != k8sNetpolUnknown || !strings.Contains(d.detail, "cannot list the pods") {
		t.Errorf("%+v", d)
	}
	if d := k8sNetpolRead(context.Background(), k8sEnv{}, o, pfAPITarget, p, k8sProbePods{}); d.outcome != k8sNetpolUnknown || !strings.Contains(d.detail, "is gone") {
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

// The install: the dry run's line says what it would do, and a warned
// row (--accept-unenforced-network-policy) goes in the install record,
// which a later run that finds it enforced takes off.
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
	i := &k8sInstaller{o: &k8sInstallOptions{acceptUnenforcedNP: true, dryRun: false}, plan: &plan,
		say: func(format string, args ...any) { said.WriteString(format) }, mark: k8sMarker{name: "m", data: map[string]string{}}}
	var applied []string
	i.env = k8sEnv{kubectlIn: func(_ context.Context, stdin []byte, _ ...string) ([]byte, error) {
		applied = append(applied, string(stdin))
		return nil, nil
	}}

	// Not enforced, accepted: noted, and the warning said.
	rows = []k8sCheck{{Name: k8sRuleNetpol, Result: k8sWarn, Detail: "does not enforce"}, {Name: "another row", Result: k8sWarn, Detail: "only warns"}}
	if err := i.preflight(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !asked.acceptUnenforcedNP || i.mark.data["network-policy"] != k8sNetpolAccepted || len(applied) != 1 || !strings.Contains(applied[0], "accepted with --accept-unenforced-network-policy") {
		t.Fatalf("asked %+v, record %v, applied %v", asked, i.mark.data, applied)
	}
	// Again: already noted, so nothing is written.
	if err := i.preflight(context.Background()); err != nil || len(applied) != 1 {
		t.Fatalf("%v %v", err, applied)
	}
	// Enforced now: the note comes off.
	rows = []k8sCheck{{Name: k8sRuleNetpol, Result: k8sPass}}
	if err := i.preflight(context.Background()); err != nil || i.mark.data["network-policy"] != "" || len(applied) != 2 {
		t.Fatalf("%v %v %v", err, i.mark.data, applied)
	}
	// With --no-probes, the check did not run: a note stays as it is.
	i.mark.data["network-policy"] = k8sNetpolAccepted
	i.o.noProbes = true
	rows = []k8sCheck{{Name: k8sRuleNetpol, Result: k8sSkip}}
	if err := i.preflight(context.Background()); err != nil || i.mark.data["network-policy"] != k8sNetpolAccepted || len(applied) != 2 {
		t.Fatalf("%v %v %v", err, i.mark.data, applied)
	}
	// Not enforced, not accepted: a failed row stops the install.
	i.o.noProbes, i.o.acceptUnenforcedNP = false, false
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

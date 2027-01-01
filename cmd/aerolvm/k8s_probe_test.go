package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// pfProbeRender is a remote cell with what the probes read: the image,
// the gateways' and a pool's placement, the operator's placement and args,
// the worker pod template (and a decoy ConfigMap the operator does not
// name), and the worker namespace's Pod Security labels.
const pfProbeRender = `
apiVersion: v1
kind: Namespace
metadata:
  name: aerolvm-workers
  labels: {app.kubernetes.io/name: aerolvm, pod-security.kubernetes.io/enforce: privileged, pod-security.kubernetes.io/warn: privileged}
---
apiVersion: aerolvm.io/v1
kind: AerolCluster
metadata: {name: cell-b}
spec:
  version: v0.8.0
  images: {registry: ghcr.io/aerol-ai}
  servers: {count: 0}
  gateways:
    nodeSelector: {aerolvm.io/pool: gateways}
    tolerations: [{key: aerolvm.io/pool, operator: Exists, effect: NoSchedule}]
  workerPools:
    - name: General_1
      runtimes: [docker, gvisor]
      nodeSelector: {aerolvm.io/pool: general}
  orchestrator:
    remote:
      apiURL: https://api.a.example
      joinURL: https://join.a.example:8443
      endpoints: ["link-1.a.example:443", "link-2.a.example:443"]
      caBundleSecret: {name: bundle}
      enrollmentSecret: {name: enroll}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cell-b-operator
  labels: {app.kubernetes.io/component: operator}
spec:
  template:
    spec:
      serviceAccountName: cell-b-operator
      nodeSelector: {aerolvm.io/pool: system}
      containers:
        - name: operator
          args: [--namespace=aerolvm, --worker-namespace=aerolvm-workers, --pod-templates=cell-b-pod-templates]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: cell-b-worker-egress, namespace: aerolvm-workers}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: aerolvm, app.kubernetes.io/component: worker}}
  policyTypes: [Egress]
  egress:
    - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: aerolvm}}}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}}]
      ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
    - to:
        - ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: cell-b-worker-ingress, namespace: aerolvm-workers}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/component: worker}}
  policyTypes: [Ingress]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: other}
data:
  worker: |
    spec: {containers: [{name: decoy}]}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cell-b-pod-templates}
data:
  server: |
    spec: {containers: [{name: server}]}
  worker: |
    spec:
      priorityClassName: aerolvm-worker
      initContainers:
        - name: preflight
          image: ghcr.io/aerol-ai/aerolvm:v0.8.0
          command: ["sandboxd", "preflight", "--pod"]
          env: [{name: SB_HOST_RUNTIMES, value: "docker,gvisor"}]
      containers:
        - name: runtime
          image: ghcr.io/aerol-ai/aerolvm-runtime:v0.8.0
          securityContext: {privileged: true}
`

const pfProbeNS = "aerolvm-preflight-test"

const pfBundlePEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

// pfPeer is a dial's answer in sandboxd preflight's JSON.
func pfPeer(issuerDN, org, spki string) string {
	return `{"name":"x","issuer":"` + issuerDN + `","issuer_dn":"CN=` + issuerDN + `,O=` + org + `","issuer_org":["` + org + `"],"spki_sha256":"` + spki + `"}`
}

// pfAt puts addr, the address a dial reached, on each row of report, in
// place of any it had.
func pfAt(report, addr string) string {
	report = regexp.MustCompile(`"addr":"[^"]*",`).ReplaceAllString(report, "")
	return strings.ReplaceAll(report, `{"name":"dial `, `{"addr":"`+addr+`","name":"dial `)
}

// pfDial is sandboxd preflight --dial's JSON for one target.
func pfDial(target, status, stage, detail, peer string) string {
	c := `{"name":"dial ` + target + `","status":"` + status + `","detail":"` + detail + `"`
	if status != "ok" {
		c += `,"fix":"allow TCP out to ` + target + `"`
	}
	if stage != "" {
		c += `,"stage":"` + stage + `"`
	}
	if peer != "" {
		c += `,"peer":` + peer
	}
	return `{"ok":` + map[bool]string{true: "true", false: "false"}[status == "ok"] + `,"checks":[` + c + `}]}`
}

const pfMachineOK = `{"ok":true,"checks":[{"name":"cgroup v2","status":"ok","detail":"unified hierarchy at /sys/fs/cgroup"}],"offers":["docker","gvisor"]}`

// pfProbePod is one pod in the fake `kubectl get pods -o json`: its phase
// and each container's end (an exit code) or wait (a reason).
type pfProbePod struct {
	phase       string
	exit        map[string]int
	wait        map[string]string
	unscheduled string
	// For the NetworkPolicy probe's listener: its restart count, and Ready
	// taken away.
	restarts int
	notReady bool
}

type probeFake struct {
	kube preflightKube
	pods map[string]pfProbePod
	// refuse is the error kubectl create gives for "Kind/name" (the probe
	// namespace's List goes by its Namespace), or for "dry-run".
	refuse  map[string]string
	created map[string]map[string]any
	dry     map[string]any
	render  string
	// listErr is what kubectl get pods fails with, when set.
	listErr error
	// The NetworkPolicy probe's listener, once made: its pod (Running and
	// Ready when unset), and the EndpointSlice read that first has a
	// ready address (sliceReadyAt; 0 never). slices counts the reads.
	listener        pfProbePod
	listenerUnready bool
	// listenerAfter, when set, is the listener once the dialers are made.
	listenerAfter        *pfProbePod
	sliceReadyAt, slices int
	// onCreate runs on each kubectl create, with the object's Kind/name.
	onCreate func(key string)
}

// targetReady says whether the listener's Service has had a ready address.
func (f *probeFake) targetReady() bool { return f.sliceReadyAt > 0 && f.slices >= f.sliceReadyAt }

// target answers the listener's pod list and its EndpointSlices, unless
// f.kube has the call (an error).
func (f *probeFake) target(ctx context.Context, args ...string) ([]byte, bool, error) {
	call := strings.Join(args, " ")
	if _, ok := f.kube[call]; ok {
		return nil, false, nil
	}
	switch call {
	case "get pods -n " + pfNetpolNS + " -o json":
		if f.created["Pod/"+k8sNetpolTarget] == nil {
			return []byte(`{"items":[]}`), true, nil
		}
		p := f.listener
		if f.listenerAfter != nil && f.created["Pod/"+k8sNetpolShut] != nil {
			p = *f.listenerAfter
		}
		var cs, conds []any
		for c, reason := range p.wait {
			cs = append(cs, map[string]any{"name": c, "state": map[string]any{"waiting": map[string]any{"reason": reason, "message": reason + " for the image"}}})
		}
		if p.restarts > 0 {
			cs = append(cs, map[string]any{"name": "listen", "restartCount": p.restarts, "state": map[string]any{}})
		}
		if p.unscheduled != "" {
			conds = append(conds, map[string]any{"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": p.unscheduled})
		}
		if !f.listenerUnready && !p.notReady && p.unscheduled == "" {
			conds = append(conds, map[string]any{"type": "Ready", "status": "True"})
		}
		raw, err := json.Marshal(map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": k8sNetpolTarget},
			"status": map[string]any{"phase": k8sOr(p.phase, "Running"), "conditions": conds, "containerStatuses": cs}}}})
		return raw, true, err
	case "get endpointslices -n " + pfNetpolNS + " -l kubernetes.io/service-name=" + k8sNetpolTarget + " -o json":
		f.slices++
		raw, err := json.Marshal(map[string]any{"items": []any{map[string]any{"endpoints": []any{
			map[string]any{"addresses": []any{"10.42.1.9"}, "conditions": map[string]any{"ready": f.targetReady()}}}}}})
		return raw, true, err
	}
	return nil, false, nil
}

func newProbeFake() *probeFake {
	ok := func(c ...string) map[string]int {
		m := map[string]int{}
		for _, n := range c {
			m[n] = 0
		}
		return m
	}
	f := &probeFake{
		kube: preflightKube{
			`get secret bundle -n aerolvm -o jsonpath={.data.ca\.crt}`: base64.StdEncoding.EncodeToString([]byte(pfBundlePEM)),
			"get serviceaccount default -n " + pfProbeNS + " -o name":  "serviceaccount/default",
			"delete namespace " + pfProbeNS + " --wait=false":          "namespace deleted",
			"logs -n " + pfProbeNS + " gateways -c link":               `{"ok":true,"checks":[{"name":"dial link-1.a.example:443","status":"ok","detail":"TCP and TLS: a certificate for aerolvm-cluster-node, issued by aerolvm-cluster-ca (not checked against a CA)","peer":` + pfPeer("aerolvm-cluster-ca", "AerolVM", "cell") + `},{"name":"dial link-2.a.example:443","status":"ok","detail":"TCP and TLS","peer":` + pfPeer("aerolvm-cluster-ca", "AerolVM", "cell") + `}]}`,
			"logs -n " + pfProbeNS + " gateways -c join":               pfDial("join.a.example:8443", "ok", "", "TCP and TLS", pfPeer("aerolvm-cluster-ca", "AerolVM", "cell")),
			"logs -n " + pfProbeNS + " operator -c api":                pfDial("api.a.example:443", "ok", "", "TCP and TLS: a certificate for api.a.example, issued by Bank Web CA, which checks against the CA bundle given", pfPeer("Bank Web CA", "Bank", "api")),
			"logs -n " + pfProbeNS + " pool-general-1 -c machine":      pfMachineOK,
			"logs -n " + pfProbeNS + " pool-general-1 -c join":         pfAt(pfDial("join.a.example:8443", "ok", "", "TCP and TLS", pfPeer("aerolvm-cluster-ca", "AerolVM", "cell")), "203.0.113.7:8443"),
			// The NetworkPolicy probe: its target namespace and Service, the
			// pod allowed out reaches the listener, and the plugin drops the
			// one under the deny-all policy.
			"get serviceaccount default -n " + pfNetpolNS + " -o name":                                "serviceaccount/default",
			"get service " + k8sNetpolTarget + " -n " + pfNetpolNS + " -o jsonpath={.spec.clusterIP}": pfNetpolIP,
			"delete namespace " + pfNetpolNS + " --wait=false --ignore-not-found":                     "namespace deleted",
			"logs -n " + pfProbeNS + " " + k8sNetpolOpen + " -c dial":                                 pfDial(pfNetpolTarget, "fail", "tls", pfNetpolNoTLS, ""),
			"logs -n " + pfProbeNS + " " + k8sNetpolShut + " -c dial":                                 pfDial(pfNetpolTarget, "fail", "tcp", pfNetpolDropped, ""),
		},
		pods: map[string]pfProbePod{
			"gateways":       {phase: "Succeeded", exit: ok("link", "join")},
			"operator":       {phase: "Succeeded", exit: ok("api")},
			"pool-general-1": {phase: "Succeeded", exit: ok("machine", "join")},
			k8sNetpolOpen:    {phase: "Succeeded", exit: ok(k8sNetpolRole)},
			k8sNetpolShut:    {phase: "Succeeded", exit: ok(k8sNetpolRole)},
		},
		refuse:       map[string]string{},
		created:      map[string]map[string]any{},
		render:       pfProbeRender,
		sliceReadyAt: 1,
	}
	return f
}

func (f *probeFake) in(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	var obj map[string]any
	if err := json.Unmarshal(stdin, &obj); err != nil {
		return nil, err
	}
	key := k8sDigStr(obj, "kind") + "/" + k8sDigStr(obj, "metadata", "name")
	if items, _ := obj["items"].([]any); len(items) > 0 {
		key = "Namespace/" + k8sDigStr(items[0], "metadata", "name")
		for _, it := range items {
			f.created[k8sDigStr(it, "kind")+"/"+k8sDigStr(it, "metadata", "name")] = it.(map[string]any)
		}
	}
	if slices.Contains(args, "--dry-run=server") {
		key, f.dry = "dry-run", obj
	} else if obj["kind"] != "List" {
		f.created[key] = obj
	}
	if e, ok := f.refuse[key]; ok {
		return nil, errors.New(e)
	}
	if f.onCreate != nil {
		f.onCreate(key)
	}
	return []byte("created"), nil
}

func (f *probeFake) run(ctx context.Context, args ...string) ([]byte, error) {
	if raw, ok, err := f.target(ctx, args...); ok {
		return raw, err
	}
	if strings.Join(args, " ") == "get pods -n "+pfProbeNS+" -o json" {
		if f.listErr != nil {
			return nil, f.listErr
		}
		var items []any
		for name, p := range f.pods {
			if f.created["Pod/"+name] == nil {
				continue
			}
			var cs []any
			for c, code := range p.exit {
				cs = append(cs, map[string]any{"name": c, "state": map[string]any{"terminated": map[string]any{"exitCode": code}}})
			}
			for c, reason := range p.wait {
				cs = append(cs, map[string]any{"name": c, "state": map[string]any{"waiting": map[string]any{"reason": reason, "message": reason + " for the image"}}})
			}
			var conds []any
			if p.unscheduled != "" {
				conds = append(conds, map[string]any{"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": p.unscheduled})
			}
			items = append(items, map[string]any{"metadata": map[string]any{"name": name},
				"status": map[string]any{"phase": p.phase, "conditions": conds, "containerStatuses": cs}})
		}
		return json.Marshal(map[string]any{"items": items})
	}
	return f.kube.run(ctx, args...)
}

func (f *probeFake) env() k8sEnv {
	return k8sEnv{kubectl: f.run, kubectlIn: f.in}
}

func (f *probeFake) probe(t *testing.T, mods ...func(*k8sRendered, *k8sPreflightOptions)) []k8sCheck {
	t.Helper()
	r, err := k8sParseRendered([]byte(f.render))
	if err != nil {
		t.Fatal(err)
	}
	o := k8sPreflightOptions{namespace: "aerolvm", probeNS: pfProbeNS, probeTimeout: time.Minute}
	for _, m := range mods {
		m(r, &o)
	}
	return k8sPreflightProbes(context.Background(), f.env(), o, r)
}

func pfShortWaits(t *testing.T) {
	t.Helper()
	poll, sa := k8sProbePoll, k8sProbeSAWait
	t.Cleanup(func() { k8sProbePoll, k8sProbeSAWait = poll, sa })
	k8sProbePoll, k8sProbeSAWait = time.Millisecond, 20*time.Millisecond
	port := k8sNetpolPort
	t.Cleanup(func() { k8sNetpolPort = port })
	k8sNetpolPort = func() int { return pfNetpolPort }
}

// A remote cell's proxy (#2128): the chart gives the operator, the
// gateways and the workers HTTPS_PROXY and NO_PROXY, so each probe that
// dials out gets them too and dials as they will; the machine check,
// which dials nothing, does not. With no proxy, no probe has one.
func TestK8sProbePlanTakesTheProxy(t *testing.T) {
	const proxyEnv = `
          env:
            - { name: HTTPS_PROXY, value: "http://proxy.bank.example:3128" }
            - { name: NO_PROXY, value: "$(KUBERNETES_SERVICE_HOST),.svc" }
            - { name: OTHER, value: "x" }`
	const opArgs = `--pod-templates=cell-b-pod-templates]`
	withProxy := strings.Replace(pfProbeRender, opArgs, opArgs+proxyEnv, 1)
	if withProxy == pfProbeRender {
		t.Fatal("the fixture's operator container moved")
	}
	for _, tc := range []struct {
		name   string
		render string
		want   string
	}{
		{name: "a proxy", render: withProxy, want: `[{"name":"HTTPS_PROXY","value":"http://proxy.bank.example:3128"},{"name":"NO_PROXY","value":"$(KUBERNETES_SERVICE_HOST),.svc"}]`},
		{name: "no proxy", render: pfProbeRender, want: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := k8sParseRendered([]byte(tc.render))
			if err != nil {
				t.Fatal(err)
			}
			dials := 0
			for _, p := range k8sPlanProbes(r, "img", true) {
				for _, c := range p.containers {
					if c["name"] == k8sProbeMachine {
						if env, _ := json.Marshal(c["env"]); strings.Contains(string(env), "HTTPS_PROXY") {
							t.Errorf("%s: the machine check got the proxy", p.name)
						}
						continue
					}
					dials++
					if env, _ := json.Marshal(c["env"]); string(env) != tc.want {
						t.Errorf("%s/%s: env %s, want %s", p.name, c["name"], env, tc.want)
					}
				}
			}
			if dials != 4 {
				t.Fatalf("%d dialing probes, want 4 (link, join, api, a pool's join)", dials)
			}
		})
	}
}

// The plan follows the render: each probe on the nodes its part goes to,
// with the chart's image, its cell dials naming the cluster's server name.
func TestK8sProbePlan(t *testing.T) {
	r, err := k8sParseRendered([]byte(pfProbeRender))
	if err != nil {
		t.Fatal(err)
	}
	if r.workerNS != "aerolvm-workers" || k8sTemplateContainer(r.workerTemplate, "containers", "runtime") == nil ||
		k8sDigStr(r.operatorPlace.nodeSelector, "aerolvm.io/pool") != "system" || r.namespaces["aerolvm-workers"]["pod-security.kubernetes.io/enforce"] != "privileged" {
		t.Fatalf("render read as %+v", r)
	}
	image := k8sProbeImage(r)
	if image != "ghcr.io/aerol-ai/aerolvm:v0.8.0" {
		t.Fatalf("image %q", image)
	}
	pods := k8sPlanProbes(r, image, true)
	var got []string
	for _, p := range pods {
		var cs []string
		for _, c := range p.containers {
			cmd, _ := json.Marshal(c["command"])
			cs = append(cs, c["name"].(string)+"="+string(cmd))
		}
		got = append(got, p.name+"@"+k8sDigStr(p.place.nodeSelector, "aerolvm.io/pool")+" "+strings.Join(cs, " "))
	}
	want := []string{
		`gateways@gateways link=["sandboxd","preflight","--dial","link-1.a.example:443","--dial","link-2.a.example:443","--server-name","aerolvm-cluster-node","--insecure","-o","json"] join=["sandboxd","preflight","--dial","join.a.example:8443","--server-name","aerolvm-cluster-node","--insecure","-o","json"]`,
		`operator@system api=["sandboxd","preflight","--dial","api.a.example:443","-o","json","--ca-file","/ca/ca.crt"]`,
		`pool-general-1@general machine=["sandboxd","preflight","--pod","-o","json"] join=["sandboxd","preflight","--dial","join.a.example:8443","--server-name","aerolvm-cluster-node","--insecure","-o","json"]`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("plan:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if pods[2].containers[0]["image"] != image || pods[2].containers[0]["env"] == nil || strings.Join(pods[2].runtimes, ",") != "docker,gvisor" {
		t.Fatalf("pool probe %+v", pods[2])
	}
	pod := k8sProbePodObject(pfProbeNS, pods[0], time.Minute)
	if k8sDig(pod, "spec", "tolerations") == nil || k8sDig(pod, "spec", "activeDeadlineSeconds") != 90 || k8sDig(pod, "spec", "automountServiceAccountToken") != false {
		t.Fatalf("pod %v", pod)
	}
	if pod := k8sProbePodObject(pfProbeNS, pods[1], time.Minute); k8sDig(pod, "spec", "volumes") == nil {
		t.Fatalf("the operator probe has no CA bundle: %v", pod)
	}
	// No probe pod is privileged: each of its own containers runs as a
	// non-root user, with every capability dropped and no way to gain
	// privilege; the pod runs under RuntimeDefault seccomp; and each goes
	// to the nodes its part goes to. The machine check is the chart's own
	// preflight container, copied as the chart renders it.
	const restricted = `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532}`
	for i, pool := range []string{"gateways", "system", "general"} {
		obj := k8sProbePodObject(pfProbeNS, pods[i], time.Minute)
		if got := k8sDigStr(obj, "spec", "nodeSelector", "aerolvm.io/pool"); got != pool {
			t.Errorf("%s goes to pool %q, want %q", pods[i].name, got, pool)
		}
		if k8sDigStr(obj, "spec", "securityContext", "seccompProfile", "type") != "RuntimeDefault" || k8sDig(obj, "spec", "securityContext", "runAsNonRoot") != true {
			t.Errorf("%s: pod securityContext %v", pods[i].name, k8sDig(obj, "spec", "securityContext"))
		}
		for _, c := range pods[i].containers {
			if c["name"] == k8sProbeMachine {
				continue
			}
			if sc, _ := json.Marshal(c["securityContext"]); string(sc) != restricted {
				t.Errorf("%s/%s: securityContext %s, want %s", pods[i].name, c["name"], sc, restricted)
			}
		}
	}

	// No CA bundle: the API URL is checked against the system roots.
	if c := k8sPlanProbes(r, image, false)[1].containers[0]; c["volumeMounts"] != nil || strings.Contains(strings.Join(k8sStrings(c["command"]), " "), "--ca-file") {
		t.Fatalf("no bundle: %v", c)
	}

	// Pod mode: no machine check, a pod per RuntimeClass.
	r.podMode, r.podClasses = true, []string{"gvisor"}
	pods = k8sPlanProbes(r, image, false)
	if len(pods) != 4 || len(pods[2].containers) != 1 || pods[3].runtimeClass != "gvisor" || pods[3].name != "class-gvisor" {
		t.Fatalf("pod mode plan %+v", pods)
	}

	// No remote cell, no template: no probe at all; and the image from the
	// spec when the template names none.
	r.cluster, r.workerTemplate, r.podMode = map[string]any{"images": map[string]any{"registry": "r.example"}, "version": "v1"}, nil, false
	if pods := k8sPlanProbes(r, k8sProbeImage(r), false); len(pods) != 0 || k8sProbeImage(r) != "r.example/aerolvm:v1" {
		t.Fatalf("no cell: %+v %q", pods, k8sProbeImage(r))
	}
	if k8sURLHostPort("http://x") != "" || k8sURLHostPort("::") != "" || k8sURLHostPort("https://x") != "x:443" {
		t.Fatal("k8sURLHostPort")
	}
	if n := k8sProbeName("pool", strings.Repeat("a", 80)); len(n) > 63 {
		t.Fatalf("name %q", n)
	}
}

func k8sStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

// Each case changes the fake cluster, then names the rows it expects: by
// name, the result and a piece of the detail.
func TestK8sPreflightProbes(t *testing.T) {
	pfShortWaits(t)
	type row struct{ name, result, has string }
	const (
		dryRun   = "the worker namespace admits the worker pod"
		link1    = "the gateways reach the link endpoint link-1.a.example:443"
		gwJoin   = "the gateways reach the join URL (join.a.example:8443)"
		poolJoin = "pool General_1 reaches the join URL (join.a.example:8443)"
		api      = "the operator reaches the API URL (api.a.example:443)"
		offers   = "pool General_1 offers its runtimes"
		cgroup   = "pool General_1: cgroup v2"
		tlsHint  = "a device may be terminating TLS; the link needs TLS passed through"
		linked   = "Enrolled condition (reason Linked)"
	)
	cases := []struct {
		name string
		mod  func(f *probeFake)
		opts func(*k8sRendered, *k8sPreflightOptions)
		rows []row
		// none: no row at all; deleted: the namespace is deleted after.
		none, kept bool
	}{
		{name: "all good", rows: []row{
			{dryRun, k8sPass, "standing in for aerolvm-workers"},
			{cgroup, k8sPass, "unified"}, {offers, k8sPass, "docker, gvisor"},
			{api, k8sPass, "checks against the CA bundle"},
			{link1, k8sPass, "Not checked against a CA"}, {link1, k8sPass, linked},
			{gwJoin, k8sPass, "checks the join port's certificate"}, {poolJoin, k8sPass, ""},
		}},
		// The probe pod has no NetworkPolicy; a worker has the chart's,
		// which shuts the private ranges. The gateways have none.
		{name: "a pool's join URL on a private address", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"] = pfAt(f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"], "10.1.2.3:8443")
			f.kube["logs -n "+pfProbeNS+" gateways -c join"] = pfAt(f.kube["logs -n "+pfProbeNS+" gateways -c join"], "10.1.2.3:8443")
		}, rows: []row{{poolJoin, k8sFail, "worker egress NetworkPolicy (cell-b-worker-egress) will not let a worker reach it"},
			{poolJoin, k8sFail, "Add it to networkPolicy.extraEgressCIDRs, as 10.1.2.3/32"}, {gwJoin, k8sPass, ""}}},
		{name: "a pool's join URL on a private address the values open", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"] = pfAt(f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"], "10.20.0.9:8443")
			f.render = strings.Replace(f.render, "        - ipBlock: {cidr: 0.0.0.0/0,", "        - ipBlock: {cidr: 10.20.0.0/16}\n    - to:\n        - ipBlock: {cidr: 0.0.0.0/0,", 1)
		}, rows: []row{{poolJoin, k8sPass, ""}}},
		{name: "a pool's join URL on IPv6, which the policy shuts", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"] = pfAt(f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"], "[2001:db8::7]:8443")
		}, rows: []row{{poolJoin, k8sFail, "as 2001:db8::7/128"}}},
		{name: "no worker egress policy rendered", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"] = pfAt(f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"], "10.1.2.3:8443")
			f.render = strings.Replace(f.render, "policyTypes: [Egress]", "policyTypes: [Ingress]", 1)
		}, rows: []row{{poolJoin, k8sPass, ""}}},
		{name: "link issuer not AerolVM", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" gateways -c link"] = pfDial("link-1.a.example:443", "ok", "", "TCP and TLS", pfPeer("Corp Proxy CA", "Corp", "proxy"))
		}, rows: []row{{link1, k8sWarn, tlsHint}, {link1, k8sWarn, "is not an AerolVM CA"}, {link1, k8sWarn, "a hint, not a trust check"}, {link1, k8sWarn, linked}}},
		{name: "link shows the API URL's key", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" gateways -c link"] = pfDial("link-1.a.example:443", "ok", "", "TCP and TLS", pfPeer("aerolvm-cluster-ca", "AerolVM", "api"))
		}, rows: []row{{link1, k8sWarn, "it answers with the API URL's key"}}},
		{name: "link under the API URL's issuer, even named AerolVM", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = pfDial("api.a.example:443", "ok", "", "TCP and TLS", pfPeer("aerolvm-cluster-ca", "AerolVM", "api"))
		}, rows: []row{{link1, k8sWarn, "under the API URL's issuer (CN=aerolvm-cluster-ca,O=AerolVM)"}, {api, k8sPass, ""}}},
		{name: "join under another issuer warns too", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"] = pfDial("join.a.example:8443", "ok", "", "TCP and TLS", pfPeer("Bank Web CA", "Bank", "api"))
		}, rows: []row{{poolJoin, k8sWarn, "the join needs TLS passed through"}, {poolJoin, k8sWarn, "the API URL's key"}, {gwJoin, k8sPass, ""}}},
		{name: "no TLS answer yet", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" gateways -c join"] = pfDial("join.a.example:8443", "fail", "tls", "TCP to join.a.example:8443 connects, but TLS fails before a certificate: EOF", "")
		}, rows: []row{{gwJoin, k8sWarn, "the cell does not answer TLS yet"}, {gwJoin, k8sWarn, "fails before a certificate: EOF"}}},
		{name: "link blocked", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" gateways -c link"] = pfDial("link-1.a.example:443", "fail", "tcp", "no answer from link-1.a.example:443 in 5s", "")
			f.pods["gateways"] = pfProbePod{phase: "Failed", exit: map[string]int{"link": 1, "join": 0}}
		}, rows: []row{{link1, k8sFail, "no answer from link-1.a.example:443 in 5s. Allow TCP out to link-1.a.example:443"}}},
		{name: "API URL fails its CA check", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = pfDial("api.a.example:443", "fail", "tls", "does not check against the CA bundle given", pfPeer("Corp Proxy CA", "Corp", "proxy"))
		}, rows: []row{{api, k8sFail, "does not check against the CA bundle given"}}},
		{name: "image does not pull", mod: func(f *probeFake) {
			f.pods["gateways"] = pfProbePod{phase: "Pending", wait: map[string]string{"link": "ImagePullBackOff"}}
		}, rows: []row{{"the probe for the gateways", k8sFail, "cannot pull ghcr.io/aerol-ai/aerolvm:v0.8.0: ImagePullBackOff for the image"}}},
		{name: "no node takes it", mod: func(f *probeFake) {
			f.pods["operator"] = pfProbePod{phase: "Pending", unscheduled: "0/3 nodes are available: 3 node(s) didn't match Pod's node affinity/selector"}
		}, rows: []row{{"the probe for the operator", k8sFail, "no node took it in 10ms: 0/3 nodes are available"}},
			opts: func(_ *k8sRendered, o *k8sPreflightOptions) { o.probeTimeout = 10 * time.Millisecond }},
		{name: "an older image has no --dial", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = "sandboxd preflight: flag provided but not defined: -dial\nUsage: ..."
			f.pods["operator"] = pfProbePod{phase: "Failed", exit: map[string]int{"api": 2}}
		}, rows: []row{{"the probe for the operator", k8sWarn, "has no sandboxd preflight --dial, so its api check did not run"}}},
		{name: "a check gives no report", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = "exec format error\n"
			f.pods["operator"] = pfProbePod{phase: "Failed", exit: map[string]int{"api": 1}}
		}, rows: []row{{"the probe for the operator", k8sFail, "its api check gave no report (exit code 1): exec format error"}}},
		{name: "a check does not end", mod: func(f *probeFake) {
			f.pods["operator"] = pfProbePod{phase: "Running"}
		}, rows: []row{{"the probe for the operator", k8sFail, "its api check did not end in 10ms (pod Running)"}},
			opts: func(_ *k8sRendered, o *k8sPreflightOptions) { o.probeTimeout = 10 * time.Millisecond }},
		{name: "a pod is gone", mod: func(f *probeFake) {
			delete(f.pods, "operator")
		}, rows: []row{{"the probe for the operator", k8sFail, "is gone"}},
			opts: func(_ *k8sRendered, o *k8sPreflightOptions) { o.probeTimeout = 10 * time.Millisecond }},
		{name: "the machine lacks a runtime", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c machine"] = `{"ok":false,"checks":[{"name":"br_netfilter","status":"fail","detail":"not loaded","fix":"modprobe br_netfilter"}],"offers":["gvisor"],"not_offered":[{"runtime":"docker","why":"no br_netfilter"}]}`
			f.pods["pool-general-1"] = pfProbePod{phase: "Failed", exit: map[string]int{"machine": 1, "join": 0}}
		}, rows: []row{{"pool General_1: br_netfilter", k8sFail, "not loaded. Load it on each node of the pool, as root: echo br_netfilter > /etc/modules-load.d/br_netfilter.conf"}, {offers, k8sFail, "lack docker (no br_netfilter)"}}},
		{name: "a report with no offers says nothing of runtimes", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c machine"] = `{"ok":true,"checks":[{"name":"cgroup v2","status":"warn","detail":"v1"}]}`
		}, rows: []row{{cgroup, k8sWarn, "v1"}, {offers, "", ""}}},
		{name: "dry run refused in the real worker namespace", mod: func(f *probeFake) {
			f.kube["get namespace aerolvm-workers -o name"] = "namespace/aerolvm-workers"
			f.refuse["dry-run"] = `pods "x" is forbidden: violates PodSecurity "restricted:latest": privileged`
		}, rows: []row{{dryRun, k8sFail, "is refused in namespace aerolvm-workers: pods \"x\" is forbidden"}}},
		{name: "dry run refused in the stand-in", mod: func(f *probeFake) {
			f.refuse["dry-run"] = `admission webhook "validate.kyverno.svc" denied the request`
		}, rows: []row{{dryRun, k8sWarn, "If your policy exempts aerolvm-workers by name, this is expected"}}},
		{name: "dry run invalid", mod: func(f *probeFake) {
			f.refuse["dry-run"] = `Pod "x" is invalid: spec.containers[0].image: Required value`
		}, rows: []row{{dryRun, k8sWarn, "not checked"}}},
		{name: "a probe pod refused", mod: func(f *probeFake) {
			f.refuse["Pod/operator"] = `admission webhook denied: no registry ghcr.io`
		}, rows: []row{{"the probe for the operator", k8sFail, "the cluster refused its pod: admission webhook denied"}, {api, "", ""}}},
		// kubectl makes a List's items one by one: the namespace may be
		// there though the create failed, so it is deleted all the same.
		{name: "namespace refused", mod: func(f *probeFake) {
			f.refuse["Namespace/"+pfProbeNS] = `namespaces is forbidden: User "dev" cannot create`
			f.kube["delete namespace "+pfProbeNS+" --wait=false --ignore-not-found"] = ""
		}, rows: []row{{"the probe pods", k8sFail, "cannot make namespace aerolvm-preflight-test and its ConfigMap ca-bundle: namespaces is forbidden"},
			{"the probe pods", k8sFail, "Preflight needs the rights `aerolvm k8s preflight --help` lists"}, {k8sProbeLeft, "", ""}}},
		{name: "namespace half made, its delete refused", mod: func(f *probeFake) {
			f.refuse["Namespace/"+pfProbeNS] = `configmaps is forbidden`
			f.kube["delete namespace "+pfProbeNS+" --wait=false --ignore-not-found"] = "!namespaces is forbidden: cannot delete"
		}, rows: []row{{"the probe pods", k8sFail, "configmaps is forbidden"},
			{k8sProbeLeft, k8sWarn, "namespace aerolvm-preflight-test is left: namespaces is forbidden: cannot delete. aerolvm k8s preflight --cleanup deletes it"}}},
		{name: "namespace not deleted at the end", mod: func(f *probeFake) {
			f.kube["delete namespace "+pfProbeNS+" --wait=false"] = "!the server is currently unable to handle the request"
		}, rows: []row{{k8sProbeLeft, k8sWarn, "namespace aerolvm-preflight-test is left: the server is currently unable to handle the request. aerolvm k8s preflight --cleanup deletes it"},
			{api, k8sPass, ""}}},
		{name: "no default ServiceAccount", mod: func(f *probeFake) {
			delete(f.kube, "get serviceaccount default -n "+pfProbeNS+" -o name")
		}, rows: []row{{"the probe pods", k8sFail, "got no default ServiceAccount in 20ms"}}},
		{name: "no right to read ServiceAccounts", mod: func(f *probeFake) {
			f.kube["get serviceaccount default -n "+pfProbeNS+" -o name"] = `!serviceaccounts "default" is forbidden`
		}, rows: []row{{"the probe pods", k8sFail, `^cannot read ServiceAccount default in namespace aerolvm-preflight-test: serviceaccounts "default" is forbidden$`}}},
		{name: "no right to list pods", mod: func(f *probeFake) {
			f.listErr = errors.New(`pods is forbidden: User "dev" cannot list`)
		}, rows: []row{{"the probe for the operator", k8sFail, `^cannot list the pods in namespace aerolvm-preflight-test: pods is forbidden: User "dev" cannot list$`}},
			opts: func(_ *k8sRendered, o *k8sPreflightOptions) { o.probeTimeout = 10 * time.Millisecond }},
		{name: "no right to read logs", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = `!pods "operator" is forbidden: cannot get resource "pods/log"`
		}, rows: []row{{"the probe for the operator", k8sFail, `cannot read its api check's log (exit code 0): pods "operator" is forbidden`}, {api, "", ""}}},
		{name: "a report leaves a target out", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" gateways -c link"] = pfDial("link-1.a.example:443", "ok", "", "TCP and TLS", pfPeer("aerolvm-cluster-ca", "AerolVM", "cell"))
		}, rows: []row{{link1, k8sPass, ""}, {"the gateways reach the link endpoint link-2.a.example:443", k8sFail, "the probe's report (exit code 0) names no dial of it"}}},
		{name: "an empty dial report", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c join"] = `{"ok":true,"checks":[]}`
		}, rows: []row{{poolJoin, k8sFail, "names no dial of it"}, {gwJoin, k8sPass, ""}}},
		{name: "an empty machine report", mod: func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" pool-general-1 -c machine"] = `{"ok":true,"checks":[]}`
		}, rows: []row{{"the probe for pool General_1", k8sFail, "its machine check gave an empty report (exit code 0)"}}},
		// sandboxd and the operator read runc as docker.
		{name: "a pool that asks for runc", mod: func(f *probeFake) {
			f.render = strings.Replace(f.render, "runtimes: [docker, gvisor]", "runtimes: [runc, gvisor]", 1)
		}, rows: []row{{offers, k8sPass, "^docker, gvisor$"}}},
		{name: "no CA bundle readable: system roots", mod: func(f *probeFake) {
			f.kube[`get secret bundle -n aerolvm -o jsonpath={.data.ca\.crt}`] = "!forbidden"
		}, rows: []row{{api, k8sPass, ""}}},
		{name: "no image", mod: func(f *probeFake) {
			f.render = strings.NewReplacer("image: ghcr.io/aerol-ai/aerolvm:v0.8.0", "image: \"\"", "  version: v0.8.0\n", "").Replace(pfProbeRender)
		}, rows: []row{{"the probe pods", k8sWarn, "names no aerolvm image"}}, kept: true},
		{name: "--no-probes", opts: func(_ *k8sRendered, o *k8sPreflightOptions) { o.noProbes = true }, none: true, kept: true},
		{name: "single mode", opts: func(r *k8sRendered, _ *k8sPreflightOptions) { r.cluster = nil }, none: true, kept: true},
		{name: "pod mode: a pod per RuntimeClass", mod: func(f *probeFake) {
			f.pods["class-gvisor"] = pfProbePod{phase: "Succeeded", exit: map[string]int{"class": 0}}
			f.pods["class-kata"] = pfProbePod{phase: "Failed", exit: map[string]int{"class": 128}}
			f.kube["logs -n "+pfProbeNS+" class-gvisor -c class"] = "v0.8.0\n"
			f.kube["logs -n "+pfProbeNS+" class-kata -c class"] = "failed to create shim task: no handler kata\n"
		}, opts: func(r *k8sRendered, _ *k8sPreflightOptions) {
			r.podMode, r.podClasses = true, []string{"gvisor", "kata"}
		},
			rows: []row{{"a pod runs in RuntimeClass gvisor", k8sPass, ""}, {"a pod runs in RuntimeClass kata", k8sFail, "exit code 128: failed to create shim task"}, {dryRun, "", ""}, {cgroup, "", ""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newProbeFake()
			deleted := false
			f.kube["delete namespace "+pfProbeNS+" --wait=false"] = "namespace deleted"
			if tc.mod != nil {
				tc.mod(f)
			}
			run := f.run
			env := f.env()
			env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
				if args[0] == "delete" && len(args) > 2 && args[2] == pfProbeNS {
					deleted = true
				}
				return run(ctx, args...)
			}
			r, err := k8sParseRendered([]byte(f.render))
			if err != nil {
				t.Fatal(err)
			}
			o := k8sPreflightOptions{namespace: "aerolvm", probeNS: pfProbeNS, probeTimeout: time.Minute}
			if tc.opts != nil {
				tc.opts(r, &o)
			}
			checks := k8sPreflightProbes(context.Background(), env, o, r)
			if tc.none && len(checks) != 0 {
				t.Fatalf("rows %+v", checks)
			}
			if deleted == tc.kept {
				t.Errorf("namespace deleted %v", deleted)
			}
			for _, want := range tc.rows {
				var got *k8sCheck
				for i := range checks {
					match := strings.Contains(checks[i].Detail, want.has)
					if exact, ok := strings.CutPrefix(want.has, "^"); ok {
						match = checks[i].Detail == strings.TrimSuffix(exact, "$")
					}
					if checks[i].Name == want.name && match {
						got = &checks[i]
					}
				}
				switch {
				case want.result == "" && pfRow(checks, want.name) != nil:
					t.Errorf("row %q should not be there: %+v", want.name, pfRow(checks, want.name))
				case want.result == "":
				case got == nil:
					t.Errorf("no row %q with %q in:\n%s", want.name, want.has, pfRowsText(checks))
				case got.Result != want.result:
					t.Errorf("row %q is %s, want %s: %s", want.name, got.Result, want.result, got.Detail)
				}
			}
		})
	}
}

func pfRowsText(checks []k8sCheck) string {
	var b strings.Builder
	for _, c := range checks {
		b.WriteString(c.Result + " " + c.Name + ": " + c.Detail + "\n")
	}
	return b.String()
}

// What the probes make: the namespace (with the worker namespace's Pod
// Security labels when it stands in for it), the CA bundle, and the dry
// run's pod, the worker template's.
func TestK8sPreflightProbesObjects(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	f.probe(t)
	ns := f.created["Namespace/"+pfProbeNS]
	labels, _ := k8sDig(ns, "metadata", "labels").(map[string]any)
	if labels[k8sProbeLabel] != "true" || labels["pod-security.kubernetes.io/enforce"] != "privileged" || labels["app.kubernetes.io/name"] != nil {
		t.Fatalf("namespace labels %v", labels)
	}
	if k8sDigStr(f.created["ConfigMap/"+k8sProbeCABundle], "data", "ca.crt") != pfBundlePEM {
		t.Fatalf("CA bundle %v", f.created["ConfigMap/"+k8sProbeCABundle])
	}
	// The chart's PriorityClass does not exist before the install, so the
	// dry run leaves it out; the template itself keeps it.
	if k8sDigStr(f.dry, "metadata", "namespace") != pfProbeNS || k8sTemplateContainer(f.dry, "containers", "runtime") == nil ||
		k8sDig(f.dry, "spec", "priorityClassName") != nil {
		t.Fatalf("dry run %v", f.dry)
	}

	// With the worker namespace there, the dry run goes in it and the
	// probe namespace gets no Pod Security label.
	f = newProbeFake()
	f.kube["get namespace aerolvm-workers -o name"] = "namespace/aerolvm-workers"
	f.probe(t)
	labels, _ = k8sDig(f.created["Namespace/"+pfProbeNS], "metadata", "labels").(map[string]any)
	if len(labels) != 1 || k8sDigStr(f.dry, "metadata", "namespace") != "aerolvm-workers" {
		t.Fatalf("labels %v, dry run in %q", labels, k8sDigStr(f.dry, "metadata", "namespace"))
	}
}

// Ctrl-C while the probes run: the wait ends, and the namespace is still
// deleted, on a context of its own.
func TestK8sPreflightProbesCancel(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	f.pods["operator"] = pfProbePod{phase: "Running"}
	ctx, cancel := context.WithCancel(context.Background())
	var delErr error
	run := f.run
	env := f.env()
	env.kubectl = func(c context.Context, args ...string) ([]byte, error) {
		if args[0] == "get" && args[1] == "pods" {
			cancel()
		}
		if args[0] == "delete" && len(args) > 2 && args[2] == pfProbeNS {
			delErr = c.Err()
		}
		return run(c, args...)
	}
	r, _ := k8sParseRendered([]byte(pfProbeRender))
	o := k8sPreflightOptions{namespace: "aerolvm", probeNS: pfProbeNS, probeTimeout: time.Hour}
	checks := k8sPreflightProbes(ctx, env, o, r)
	if delErr != nil || pfRow(checks, "the probe for the operator") == nil {
		t.Fatalf("delete ctx %v, rows:\n%s", delErr, pfRowsText(checks))
	}
	// A cancelled wait for the ServiceAccount ends too.
	f = newProbeFake()
	delete(f.kube, "get serviceaccount default -n "+pfProbeNS+" -o name")
	if err := k8sWaitServiceAccount(ctx, f.env(), pfProbeNS); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

// The command: probes run in a fresh namespace, --cleanup deletes what a
// killed run left, and a bad --probe-timeout is a usage error.
func TestK8sPreflightCommandProbes(t *testing.T) {
	pfShortWaits(t)
	h := newHarness(t)
	pf := newPF()
	f := newProbeFake()
	for k, v := range pf.kube {
		f.kube[k] = v
	}
	f.kube["get namespace aerolvm-workers -o name"] = "namespace/aerolvm-workers"
	f.kube["delete namespace -l aerolvm.io/preflight=true --wait=false"] = "namespace \"aerolvm-preflight-0a1b2c3d\" deleted\n"
	origEnv, origNS := k8sEnvFor, k8sProbeNamespace
	t.Cleanup(func() { k8sEnvFor, k8sProbeNamespace = origEnv, origNS })
	k8sProbeNamespace = func() string { return pfProbeNS }
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv {
		env := f.env()
		env.helm = func(context.Context, ...string) ([]byte, error) { return []byte(pfProbeRender), nil }
		return env
	}
	if code := h.run("k8s", "preflight", "--probe-timeout", "1m", "--json"); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "the gateways reach the link endpoint link-1.a.example:443") {
		t.Fatalf("stdout %s", h.stdout.String())
	}
	if code := h.run("k8s", "preflight", "--cleanup"); code != exitOK || !strings.Contains(h.stderr.String(), `aerolvm-preflight-0a1b2c3d" deleted`) {
		t.Fatalf("cleanup %d %q", code, h.stderr.String())
	}
	f.kube["delete namespace -l aerolvm.io/preflight=true --wait=false"] = ""
	if code := h.run("k8s", "preflight", "--cleanup"); code != exitOK || !strings.Contains(h.stderr.String(), "no probe namespace left") {
		t.Fatalf("cleanup, none left: %d %q", code, h.stderr.String())
	}
	f.kube["delete namespace -l aerolvm.io/preflight=true --wait=false"] = "!forbidden"
	if code := h.run("k8s", "preflight", "--cleanup"); code != exitError || !strings.Contains(h.stderr.String(), "forbidden") {
		t.Fatalf("cleanup refused: %d %q", code, h.stderr.String())
	}
	if code := h.run("k8s", "preflight", "--probe-timeout", "0s"); code != exitUsage {
		t.Fatalf("--probe-timeout 0: %d", code)
	}
	if n := origNS(); !strings.HasPrefix(n, "aerolvm-preflight-") || len(n) != len("aerolvm-preflight-")+8 || n == origNS() {
		t.Fatalf("namespace name %q", n)
	}
}

// Ctrl-C during a run: it says it deletes the namespace, deletes it, and
// exits as the signal asks.
func TestK8sPreflightCommandInterrupt(t *testing.T) {
	pfShortWaits(t)
	h := newHarness(t)
	f := newProbeFake()
	for k, v := range newPF().kube {
		f.kube[k] = v
	}
	f.pods["operator"] = pfProbePod{phase: "Running"}
	origEnv, origNS := k8sEnvFor, k8sProbeNamespace
	t.Cleanup(func() { k8sEnvFor, k8sProbeNamespace = origEnv, origNS })
	k8sProbeNamespace = func() string { return pfProbeNS }
	deleted := make(chan struct{}, 1)
	sent := false
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv {
		env := f.env()
		env.helm = func(context.Context, ...string) ([]byte, error) { return []byte(pfProbeRender), nil }
		env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
			if args[0] == "get" && args[1] == "pods" && !sent {
				sent = true
				h.interrupt <- os.Interrupt
				<-ctx.Done()
			}
			if args[0] == "delete" && len(args) > 2 && args[2] == pfProbeNS {
				deleted <- struct{}{}
			}
			return f.run(ctx, args...)
		}
		return env
	}
	code := h.run("k8s", "preflight", "--probe-timeout", "1h")
	if code != signalExit(os.Interrupt) || len(deleted) != 1 || !strings.Contains(h.stderr.String(), "aerolvm: stopped (interrupt)") {
		t.Fatalf("exit %d, deleted %d, stderr %q", code, len(deleted), h.stderr.String())
	}
	if strings.Contains(h.stderr.String(), "is left") {
		t.Fatalf("a deleted namespace named as left: %q", h.stderr.String())
	}

	// A delete that fails: the stopped run names the namespace left.
	h = newHarness(t)
	sent = false
	<-deleted
	f.kube["delete namespace "+pfProbeNS+" --wait=false"] = "!the server is currently unable to handle the request"
	code = h.run("k8s", "preflight", "--probe-timeout", "1h")
	if want := "aerolvm: namespace " + pfProbeNS + " is left: the server is currently unable to handle the request. aerolvm k8s preflight --cleanup deletes it"; code != signalExit(os.Interrupt) || !strings.Contains(h.stderr.String(), want) {
		t.Fatalf("exit %d, stderr %q, want %q", code, h.stderr.String(), want)
	}
}

// A second Ctrl-C stops preflight at once (k8sExit). Once the probe
// namespace's create has started, it names the namespace, which the
// delete may not have reached; before that, there is none to name.
func TestK8sPreflightCommandInterruptedTwice(t *testing.T) {
	pfShortWaits(t)
	for _, tc := range []struct {
		name string
		at   func(args []string) bool // the kubectl call both Ctrl-Cs come in
		want string
	}{
		{"while the probes run", func(args []string) bool { return args[0] == "get" && args[1] == "pods" && !slices.Contains(args, "-A") },
			"aerolvm: k8s preflight stopped at once (interrupt); namespace " + pfProbeNS + " may be left: aerolvm k8s preflight --cleanup deletes it"},
		{"before the probe namespace", func([]string) bool { return true },
			"aerolvm: k8s preflight stopped at once (interrupt)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			f := newProbeFake()
			for k, v := range newPF().kube {
				f.kube[k] = v
			}
			f.pods["operator"] = pfProbePod{phase: "Running"}
			origEnv, origNS, exit := k8sEnvFor, k8sProbeNamespace, k8sExit
			t.Cleanup(func() { k8sEnvFor, k8sProbeNamespace, k8sExit = origEnv, origNS, exit })
			k8sProbeNamespace = func() string { return pfProbeNS }
			exited := make(chan int, 1)
			k8sExit = func(code int) { exited <- code }
			sent := false
			k8sEnvFor = func(*app, *commonFlags, string) k8sEnv {
				env := f.env()
				env.helm = func(context.Context, ...string) ([]byte, error) { return []byte(pfProbeRender), nil }
				env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
					if tc.at(args) && !sent {
						sent = true
						h.interrupt <- os.Interrupt
						<-ctx.Done()
						h.interrupt <- os.Interrupt
						select {
						case code := <-exited:
							exited <- code
						case <-time.After(10 * time.Second):
						}
					}
					return f.run(ctx, args...)
				}
				return env
			}
			h.run("k8s", "preflight", "--probe-timeout", "1h")
			select {
			case code := <-exited:
				if code != signalExit(os.Interrupt) || !strings.Contains(h.stderr.String(), tc.want) {
					t.Fatalf("exit %d, stderr %q, want %q", code, h.stderr.String(), tc.want)
				}
			default:
				t.Fatalf("a second Ctrl-C did not stop preflight at once\n%s", h.stderr.String())
			}
		})
	}
}

// The worker egress policy's rules, as NetworkPolicy reads them: an
// ipBlock and its excepts, ports and port ranges (TCP only), a rule with
// no "to" (every address), and selectors, which reach only pods.
func TestK8sWorkerEgress(t *testing.T) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(`
metadata: {name: w}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/component: worker}}
  policyTypes: [Ingress, Egress]
  egress:
    - to: [{podSelector: {}}]
    - to: [{ipBlock: {cidr: 198.51.100.0/24, except: [198.51.100.128/25, bad]}}]
      ports: [{port: 443}, {protocol: UDP, port: 8443}, {port: 9000, endPort: 9010}, {port: https}]
    - to: [{ipBlock: {cidr: 10.9.0.0/16}}, {ipBlock: {cidr: not-a-cidr}}]
`), &doc); err != nil {
		t.Fatal(err)
	}
	e := k8sWorkerEgress(doc)
	if e == nil || e.name != "w" {
		t.Fatalf("policy %+v", e)
	}
	for addr, want := range map[string]bool{
		"198.51.100.7:443":     true,  // in the block, an open port
		"198.51.100.7:8443":    false, // UDP only
		"198.51.100.7:9005":    true,  // in the port range
		"198.51.100.7:9011":    false, // past it
		"198.51.100.200:443":   false, // an except
		"10.9.1.1:22":          true,  // a block with every port
		"[::ffff:10.9.1.1]:22": true,  // the same, as IPv4 in IPv6
		"203.0.113.1:443":      false, // in no block
	} {
		if got := e.allows(netip.MustParseAddrPort(addr)); got != want {
			t.Errorf("%s: allows %v, want %v", addr, got, want)
		}
	}
	// A rule with no "to" opens every address, on its ports.
	all := &k8sEgress{rules: []k8sEgressRule{{all: true, ports: []k8sEgressPort{{protocol: "TCP", port: 443}}}}}
	if !all.allows(netip.MustParseAddrPort("203.0.113.1:443")) || all.allows(netip.MustParseAddrPort("203.0.113.1:80")) {
		t.Error("a rule with no to")
	}
	// Not the workers', or not egress: nil.
	for _, edit := range []func(map[string]any){
		func(d map[string]any) {
			k8sDig(d, "spec", "podSelector", "matchLabels").(map[string]any)[k8sComponent] = "gateway"
		},
		func(d map[string]any) { d["spec"].(map[string]any)["policyTypes"] = []any{"Ingress"} },
	} {
		var d map[string]any
		_ = yaml.Unmarshal([]byte("spec: {podSelector: {matchLabels: {app.kubernetes.io/component: worker}}, policyTypes: [Egress]}"), &d)
		edit(d)
		if k8sWorkerEgress(d) != nil {
			t.Errorf("read %v as the worker egress policy", d)
		}
	}
}

// The real kubectl runner with stdin.
func TestKubectlInRunner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for kubectl")
	}
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "kubectl"), "#!/bin/sh\nif [ \"$3\" = fail ]; then echo \"no access\" >&2; exit 1; fi\necho \"$@\"; IFS= read -r line; printf '%s' \"$line\"\n")
	if err := os.Chmod(filepath.Join(dir, "kubectl"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	out, err := kubectlInRunner("prod")(context.Background(), []byte("{}"), "create", "-f", "-")
	if err != nil || strings.TrimSpace(string(out)) != "--context prod create -f -\n{}" {
		t.Fatalf("out = %q, %v", out, err)
	}
	if _, err := kubectlInRunner("")(context.Background(), []byte("{}"), "create", "x", "fail"); err == nil || !strings.Contains(err.Error(), "kubectl create x fail: no access") {
		t.Fatalf("failure = %v", err)
	}
}

// A cell installed from Aerol's console: the operator's probe also dials
// the enrollment URL, against the system roots as the trade does; and
// with no caBundleSecret, an API URL certificate the system roots do not
// check only warns, as the trade brings the CA bundle the operator uses.
func TestK8sProbeEnrollURL(t *testing.T) {
	pfShortWaits(t)
	const (
		apiRow    = "the operator reaches the API URL (api.a.example:443)"
		enrollRow = "the operator reaches the enrollment URL (enroll.aerol.example:443)"
	)
	token := func(bundle bool) func(*probeFake) {
		return func(f *probeFake) {
			repl := "enrollmentTokenSecret: {name: enroll-token}\n      enrollURL: https://enroll.aerol.example/v1\n      dataPlaneCASecret: {name: data-plane-chain}"
			f.render = strings.Replace(f.render, "enrollmentSecret: {name: enroll}", repl, 1)
			if !bundle {
				f.render = strings.Replace(f.render, "      caBundleSecret: {name: bundle}\n", "", 1)
			}
			f.pods["operator"] = pfProbePod{phase: "Succeeded", exit: map[string]int{"api": 0, "enroll": 0}}
			f.kube["logs -n "+pfProbeNS+" operator -c enroll"] = pfDial("enroll.aerol.example:443", "ok", "", "TCP and TLS: a certificate for enroll.aerol.example, issued by R11, which checks against the system roots", pfPeer("R11", "Let's Encrypt", "enroll"))
		}
	}
	// sandboxd's detail ends with Go's own x509 error (internal/nodejoin).
	shown := func(err string) func(*probeFake) {
		return func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = pfDial("api.a.example:443", "fail", "tls", "TCP connects, but the certificate shown is a certificate for api.a.example, issued by Aerol API CA, which does not check against the system roots for api.a.example: "+err, pfPeer("Aerol API CA", "Aerol", "api"))
		}
	}
	untrusted := shown("x509: certificate signed by unknown authority")
	const noFix = ". The CA bundle the enrollment trade brings cannot fix this: it changes only which roots the certificate is checked against"
	bundle := `get secret bundle -n aerolvm -o jsonpath={.data.ca\.crt}`
	cases := []struct {
		name   string
		setup  []func(*probeFake)
		row    string
		result string
		detail string
	}{
		{"the enrollment URL answers", []func(*probeFake){token(false)}, enrollRow, k8sPass, "checks against the system roots"},
		{"the enrollment URL does not check", []func(*probeFake){token(false), func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c enroll"] = pfDial("enroll.aerol.example:443", "fail", "tls", "TCP connects, but the certificate shown is a certificate for proxy.bank, issued by Bank Proxy CA, which does not check against the system roots", pfPeer("Bank Proxy CA", "Bank", "proxy"))
		}}, enrollRow, k8sFail, "issued by Bank Proxy CA, which does not check against the system roots"},
		{"the API URL's CA comes in the trade", []func(*probeFake){token(false), untrusted}, apiRow, k8sWarn,
			"x509: certificate signed by unknown authority. It was checked against the system roots, as no caBundleSecret is set: the operator checks the API URL against the CA bundle the enrollment trade brings"},
		// Go checks the name and the dates before it looks for a root,
		// so the trade's CA bundle cannot fix these.
		{"the API URL's certificate names another host", []func(*probeFake){token(false), shown("x509: certificate is valid for proxy.bank, not api.a.example")}, apiRow, k8sFail,
			"x509: certificate is valid for proxy.bank, not api.a.example" + noFix},
		{"the API URL's certificate is out of date", []func(*probeFake){token(false), shown("x509: certificate has expired or is not yet valid: current time 2026-12-25T00:00:00Z is after 2026-01-01T00:00:00Z")}, apiRow, k8sFail,
			"is after 2026-01-01T00:00:00Z" + noFix},
		{"a caBundleSecret given still fails", []func(*probeFake){token(true), untrusted}, apiRow, k8sFail, "does not check against the system roots for api.a.example: x509: certificate signed by unknown authority"},
		// The values name a caBundleSecret, so the operator takes no CA
		// from the trade: one that gives no bundle fails, and says why.
		{"a caBundleSecret with an empty ca.crt", []func(*probeFake){token(true), untrusted, func(f *probeFake) { f.kube[bundle] = "" }}, apiRow, k8sFail,
			"unknown authority. It was checked against the system roots, as Secret bundle (caBundleSecret) has an empty ca.crt"},
		{"a caBundleSecret that cannot be read", []func(*probeFake){token(true), untrusted, func(f *probeFake) { f.kube[bundle] = "!forbidden" }}, apiRow, k8sFail,
			"unknown authority. It was checked against the system roots, as Secret bundle (caBundleSecret) could not be read: forbidden"},
		{"a caBundleSecret not base64", []func(*probeFake){token(true), untrusted, func(f *probeFake) { f.kube[bundle] = "%%%" }}, apiRow, k8sFail,
			"unknown authority. It was checked against the system roots, as Secret bundle (caBundleSecret) could not be read: illegal base64"},
		// A Peer comes only at the tls stage today; a later stage that
		// keeps it failed past the certificate, which the trade can't fix.
		{"a certificate shown, a later stage fails", []func(*probeFake){token(false), func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = pfDial("api.a.example:443", "fail", "http", "TLS checks, but the API answers 502", pfPeer("Aerol API CA", "Aerol", "api"))
		}}, apiRow, k8sFail, "TLS checks, but the API answers 502"},
		{"no TLS answer at the API URL still fails", []func(*probeFake){token(false), func(f *probeFake) {
			f.kube["logs -n "+pfProbeNS+" operator -c api"] = pfDial("api.a.example:443", "fail", "tls", "TCP to api.a.example:443 connects, but TLS fails before a certificate: EOF", "")
		}}, apiRow, k8sFail, "TLS fails before a certificate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newProbeFake()
			for _, s := range tc.setup {
				s(f)
			}
			checks := f.probe(t)
			c := pfRow(checks, tc.row)
			if c == nil {
				t.Fatalf("no row %q in:\n%s", tc.row, pfRowsText(checks))
			}
			if c.Result != tc.result || !strings.Contains(c.Detail, tc.detail) {
				t.Fatalf("%s %q, want %s with %q", c.Result, c.Detail, tc.result, tc.detail)
			}
			// A row that wants no note gets none: with no certificate
			// shown, or a failure past it, the roots are not the cause.
			if !strings.Contains(tc.detail, ". It was checked against") && !strings.Contains(tc.detail, noFix) {
				for _, n := range []string{". It was checked against", ". The CA bundle the enrollment trade brings"} {
					if strings.Contains(c.Detail, n) {
						t.Fatalf("%q has a note %q", c.Detail, n)
					}
				}
			}
		})
	}

	// The plan: the enrollment dial has no --ca-file, even with a bundle;
	// a cell with no token dials no enrollment URL.
	for _, tc := range []struct {
		bundle bool
		want   string
	}{
		{false, `api=["sandboxd","preflight","--dial","api.a.example:443","-o","json"] enroll=["sandboxd","preflight","--dial","enroll.aerol.example:443","-o","json"]`},
		{true, `api=["sandboxd","preflight","--dial","api.a.example:443","-o","json","--ca-file","/ca/ca.crt"] enroll=["sandboxd","preflight","--dial","enroll.aerol.example:443","-o","json"]`},
	} {
		f := newProbeFake()
		token(tc.bundle)(f)
		r, err := k8sParseRendered([]byte(f.render))
		if err != nil {
			t.Fatal(err)
		}
		op := k8sPlanProbes(r, "img", tc.bundle)[1]
		var cs []string
		for _, c := range op.containers {
			cmd, _ := json.Marshal(c["command"])
			cs = append(cs, c["name"].(string)+"="+string(cmd))
		}
		if got := strings.Join(cs, " "); op.name != "operator" || got != tc.want || op.tradedCA == tc.bundle {
			t.Fatalf("bundle %v: %s %s (tradedCA %v), want %s", tc.bundle, op.name, got, op.tradedCA, tc.want)
		}
	}
	r, err := k8sParseRendered([]byte(strings.Replace(pfProbeRender, "enrollmentSecret: {name: enroll}", "enrollmentSecret: {name: enroll}\n      enrollURL: https://enroll.aerol.example", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if op := k8sPlanProbes(r, "img", true)[1]; len(op.containers) != 1 || op.tradedCA {
		t.Fatalf("no token: %+v", op)
	}
}

// The dry run leaves out what only the install makes: the chart's
// PriorityClass and, with audit.credentials.serviceAccount.create, its
// ServiceAccount. Admission refuses a pod that names either before the
// install, and the row would blame the namespace's policy.
func TestK8sPrivilegedDryRunLeavesOutTheInstallsObjects(t *testing.T) {
	pfShortWaits(t)
	f := newProbeFake()
	f.render = strings.Replace(pfProbeRender, "      priorityClassName: aerolvm-worker\n",
		"      priorityClassName: aerolvm-worker\n      serviceAccountName: aerolvm-node\n      serviceAccount: aerolvm-node\n", 1)
	if !strings.Contains(f.render, "serviceAccountName: aerolvm-node") {
		t.Fatal("the worker template moved: pfProbeRender changed")
	}
	f.probe(t)
	spec, _ := k8sDig(f.dry, "spec").(map[string]any)
	if spec == nil || spec["containers"] == nil {
		t.Fatalf("dry run %v", f.dry)
	}
	for _, k := range []string{"priorityClassName", "serviceAccountName", "serviceAccount"} {
		if _, ok := spec[k]; ok {
			t.Errorf("the dry run names %s %v, which only the install makes", k, spec[k])
		}
	}

	// The chart names that account when it makes one: the case is real.
	helm := preflightChartHelm(t)
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte(pfChartValues), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(helm, "template", "aerolvm", filepath.Join("..", "..", "charts", "aerolvm"), "--namespace", "aerolvm", "-f", values,
		"--kube-version", "v1.31.0", "--api-versions=apps/v1/StatefulSet,admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy",
		"--set", "audit.credentials.serviceAccount.create=true").CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v: %s", err, raw)
	}
	r, err := k8sParseRendered(raw)
	if err != nil {
		t.Fatal(err)
	}
	if k8sDigStr(r.workerTemplate, "spec", "serviceAccountName") == "" {
		t.Fatal("the chart's worker template names no ServiceAccount with audit.credentials.serviceAccount.create=true")
	}
	var dry map[string]any
	env := k8sEnv{kubectlIn: func(_ context.Context, stdin []byte, _ ...string) ([]byte, error) {
		return nil, json.Unmarshal(stdin, &dry)
	}}
	k8sPrivilegedDryRun(context.Background(), env, r, "aerolvm-workers", false)
	if got := k8sDigStr(dry, "spec", "serviceAccountName"); got != "" || k8sDig(dry, "spec", "containers") == nil {
		t.Fatalf("the chart's dry run names ServiceAccount %q: %v", got, dry)
	}
}

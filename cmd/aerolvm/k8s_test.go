package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
)

func runtimeGOOS() string { return runtime.GOOS }

// A worker pod as the chart makes it: no token, emptyDirs, the API port,
// a sandbox range set by C3, the API token from its Secret, the edge
// certificate mounted by key (C25), runtime and agent privileged, and an
// EC2 machine under it. Another app's pod in the namespace is not checked.
const k8sGoodPods = `{"items":[{
  "metadata":{"name":"aerolvm-0","labels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"aerolvm","app.kubernetes.io/component":"worker"}},
  "spec":{
    "nodeName":"ip-10-0-1-5.ec2.internal",
    "automountServiceAccountToken":false,
    "volumes":[{"name":"containerd","emptyDir":{}},{"name":"netns","emptyDir":{}},
      {"name":"edge-tls","secret":{"secretName":"aerolvm-edge-tls","items":[{"key":"tls.crt","path":"tls.crt"},{"key":"tls.key","path":"tls.key"}]}}],
    "containers":[
      {"name":"runtime","image":"ghcr.io/aerol-ai/aerolvm-runtime:v1","securityContext":{"privileged":true}},
      {"name":"agent","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":21212}],"securityContext":{"privileged":true},
       "env":[{"name":"SB_CONTAINERD_BRIDGE_SUBNET","value":"10.200.0.0/16"},
         {"name":"SB_PAT_TOKEN","valueFrom":{"secretKeyRef":{"name":"aerolvm-api-token","key":"SB_PAT_TOKEN"}}},
         {"name":"SB_ROUTE_DNS_ADDR","value":"127.0.0.1:53053"}]},
      {"name":"egress","image":"ghcr.io/aerol-ai/aerolvm:v1","securityContext":{"privileged":false}}]},
  "status":{"podIP":"10.244.0.12"}},
  {"metadata":{"name":"other-install-0","labels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"other","app.kubernetes.io/component":"worker"}},
   "spec":{"containers":[{"name":"runtime","image":"ghcr.io/x/unsigned:v1","securityContext":{"privileged":true}}],"volumes":[{"name":"h","hostPath":{"path":"/"}}]}}]}`

// The machine under the worker pod, and its IMDS settings as the aws CLI
// prints them.
const (
	k8sGoodNodes = "ip-10-0-1-5.ec2.internal\taws:///us-east-1a/i-0abc\nkind-node\tkind://docker/aerolvm/kind-node\n"
	k8sGoodIMDS  = `{"Reservations":[{"Instances":[{"InstanceId":"i-0abc","MetadataOptions":{"HttpTokens":"required","HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"}}]}]}`
)

// k8sNamespaceLabelled is a namespace whose Pod Security enforce label is level.
func k8sNamespaceLabelled(level string) string {
	return `{"metadata":{"labels":{"kubernetes.io/metadata.name":"x","pod-security.kubernetes.io/enforce":"` + level + `"}}}`
}

// The chart's egress NetworkPolicy as the API server returns it (C24),
// with the range a bank opened on purpose, and another app's policy that
// does not select the worker.
const k8sGoodPolicies = `{"items":[{
  "metadata":{"name":"aerolvm-worker-egress"},
  "spec":{
    "podSelector":{"matchLabels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"aerolvm","app.kubernetes.io/component":"worker"}},
    "policyTypes":["Egress"],
    "egress":[
      {"to":[{"podSelector":{"matchLabels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"aerolvm"}}}]},
      {"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},"podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}],
       "ports":[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]},
      {"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10","169.254.0.0/16","10.96.0.1/32"]}}]},
      {"to":[{"ipBlock":{"cidr":"10.50.0.0/16"}},{"ipBlock":{"cidr":"not-a-cidr"}}]}]}},
  {"metadata":{"name":"other-app"},"spec":{"podSelector":{"matchLabels":{"app":"other"}},"policyTypes":["Egress"],"egress":[{}]}}]}`

// The cluster DNS pods, and the API server behind its Service.
const (
	k8sDNSPods      = `{"items":[{"metadata":{"name":"coredns-a"},"status":{"podIP":"10.244.0.3"}},{"metadata":{"name":"coredns-b"},"status":{"podIP":"fd00::3"}},{"metadata":{"name":"coredns-c"},"status":{"podIP":""}}]}`
	k8sAPIEndpoints = `{"items":[{"endpoints":[{"addresses":["172.18.0.2"]},{"addresses":["fd00::2"]}],"ports":[{"port":6443}]}]}`
)

// The worker namespace in the cluster-mode fixtures.
const k8sWorkerNS = "aerolvm-workers"

type fakeK8s struct {
	pods         string
	workerPods   string // pods in k8sWorkerNS
	podsErr      error
	apiIP        string
	policies     string
	policiesErr  error
	workerPolicy string // NetworkPolicies in k8sWorkerNS
	dnsPods      string
	apiEndpoints string
	namespaces   map[string]string
	nodes        string
	// routes are the Gateway API route lists by resource; a resource that
	// is not a key answers as a CRD that is not installed.
	routes    map[string]string
	routesErr map[string]error
	gateways  map[string]string // "namespace/name" → Gateway
	awsOut    string
	awsErr    error
	awsCalls  []string
	cosignErr map[string]error
	probeOut  map[string]string
	probeErr  error
	probeErrs map[string]error // by runtime
	commands  []string
	signed    []string
	// Pod mode (k8s_podmode_test.go): the sandbox namespace's policies,
	// the RBAC bindings and roles ("ns/name" for a Role, "name" for a
	// ClusterRole), the RuntimeClasses that exist, and the admission
	// policies and their bindings.
	sandboxPolicies     string
	roleBindings        string
	clusterRoleBindings string
	roles               map[string]string
	runtimeClasses      map[string]bool
	admissionPolicies   string
	admissionBindings   string
	// runtimeDry answers a RuntimeClass dry-run create (k8s_podmode.go).
	// nil is the chart's policy: refuse a pod with no class, admit one
	// that names a class. runtimeCreates records each create's args.
	runtimeDry     func(stdin []byte) ([]byte, error)
	runtimeCreates []string
	// The cross-worker gateway probe (k8s_crossgateway_test.go): the
	// AerolNodes, the sandbox pods each read returns, in order (the last one
	// repeats), what the probe sandbox prints for the command that carries
	// its marker, and every kubectl call made.
	aerolNodes   string
	kubectlCalls []string
	sandboxPods  []string
	podReads     int
	crossOut     string
	crossErr     error
	// The sandboxes it holds (hold): each hold asked for, as "runtime image
	// zone"; the worker each held pod runs on, by name (the holds made are
	// named probe-1, probe-2, … in order); what makes every hold after the
	// first fail; and each pod released, in order.
	holds     []string
	made      int
	heldOn    map[string]string
	secondErr error
	released  []string
	// The edge (k8s_edge_test.go): its Services by name, each Secret's
	// tls.crt as kubectl's jsonpath prints it ("namespace/name"), what a
	// Secret read fails with, the DNS the edge check asks, and what the
	// edge serves at an address (nil: verify compares nothing). Each
	// AerolCluster ("namespace/name") is its annotations, as
	// kubectl's jsonpath prints them; one not listed does not exist.
	edgeSvcs      map[string]string
	secrets       map[string]string
	secretErrs    map[string]error
	resolver      edgedns.Resolver
	aerolClusters map[string]string
	served        func(addr, sni string) (*x509.Certificate, error)
	roots         *x509.CertPool // the edge chain rule's CAs; nil is this machine's
	// A remote cell's gateways (k8s_celllink_test.go): each pod's /health
	// through the pod proxy and its agent's log, by pod name; a pod not
	// listed answers neither. aerolClusterJSON is each AerolCluster
	// ("namespace/name") as -o json prints it.
	health           map[string]string
	logs             map[string]string
	aerolClusterJSON map[string]string
}

// goodK8s is a clean single-mode install: every check passes.
func goodK8s() *fakeK8s {
	return &fakeK8s{pods: k8sGoodPods, apiIP: "10.96.0.1", policies: k8sGoodPolicies, dnsPods: k8sDNSPods, apiEndpoints: k8sAPIEndpoints,
		namespaces: map[string]string{"aerolvm": k8sNamespaceLabelled("privileged")}, nodes: k8sGoodNodes, awsOut: k8sGoodIMDS}
}

// servedCert is f.served as k8sEnv.servedCert takes it; nil without one.
func (f *fakeK8s) servedCert() func(context.Context, string, string) (*x509.Certificate, error) {
	if f.served == nil {
		return nil
	}
	return func(_ context.Context, addr, sni string) (*x509.Certificate, error) { return f.served(addr, sni) }
}

func (f *fakeK8s) env() k8sEnv {
	// An empty fixture answers like a kubectl without the right to read it.
	answer := func(fixture string) ([]byte, error) {
		if fixture == "" {
			return nil, errors.New("forbidden")
		}
		return []byte(fixture), nil
	}
	return k8sEnv{
		resolver:   f.resolver,
		servedCert: f.servedCert(),
		roots:      f.roots,
		kubectlIn: func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			f.runtimeCreates = append(f.runtimeCreates, strings.Join(args, " "))
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !slices.Contains(args, "--dry-run=server") {
				return nil, errors.New("create without --dry-run=server")
			}
			if f.runtimeDry != nil {
				return f.runtimeDry(stdin)
			}
			return f.runtimeDryDefault(stdin)
		},
		kubectl: func(_ context.Context, args ...string) ([]byte, error) {
			f.kubectlCalls = append(f.kubectlCalls, strings.Join(args, " "))
			switch {
			case args[0] == "get" && args[1] == "aerolnodes":
				return answer(f.aerolNodes)
			case args[0] == "get" && args[1] == "pod":
				node, ok := f.heldOn[args[2]]
				if !ok {
					return nil, errors.New(`Error from server (NotFound): pods "` + args[2] + `" not found`)
				}
				labels := ""
				if node != "" {
					labels = `"aerolvm.io/node":"` + node + `"`
				}
				return []byte(`{"metadata":{"name":"` + args[2] + `","labels":{` + labels + `}}}`), nil
			case args[0] == "get" && args[1] == "pods" && args[3] == "kube-system":
				return answer(f.dnsPods)
			case args[0] == "get" && args[1] == "pods" && args[3] == k8sSandboxNS:
				if len(f.sandboxPods) == 0 {
					return nil, errors.New("forbidden")
				}
				i := min(f.podReads, len(f.sandboxPods)-1)
				f.podReads++
				return answer(f.sandboxPods[i])
			case args[0] == "get" && args[1] == "pods" && args[3] == k8sWorkerNS:
				return answer(f.workerPods)
			case args[0] == "get" && args[1] == "pods":
				return []byte(f.pods), f.podsErr
			case args[0] == "get" && args[1] == "svc" && f.edgeSvcs[args[2]] != "":
				return []byte(f.edgeSvcs[args[2]]), nil
			case args[0] == "get" && args[1] == "svc":
				return []byte(f.apiIP), nil
			case args[0] == "get" && args[1] == "--raw":
				pod := strings.SplitN(strings.Split(args[2], "/pods/")[1], ":", 2)[0]
				h, ok := f.health[pod]
				if !ok {
					return nil, errors.New(`Error from server (ServiceUnavailable): the server is currently unable to handle the request`)
				}
				return answer(h)
			case args[0] == "logs":
				return answer(f.logs[args[3]])
			case args[0] == "get" && args[1] == "aerolcluster" && slices.Contains(args, "json"):
				c, ok := f.aerolClusterJSON[args[4]+"/"+args[2]]
				if !ok {
					return nil, errors.New(`Error from server (NotFound): aerolclusters.aerolvm.io "` + args[2] + `" not found`)
				}
				return answer(c)
			case args[0] == "get" && args[1] == "aerolcluster":
				login, ok := f.aerolClusters[args[4]+"/"+args[2]]
				if !ok {
					return nil, errors.New(`Error from server (NotFound): aerolclusters.aerolvm.io "` + args[2] + `" not found`)
				}
				return []byte(login), nil
			case args[0] == "get" && args[1] == "secret":
				if err := f.secretErrs[args[4]+"/"+args[2]]; err != nil {
					return nil, err
				}
				return answer(f.secrets[args[4]+"/"+args[2]])
			case args[0] == "get" && args[1] == "networkpolicies" && args[3] == k8sWorkerNS:
				return answer(f.workerPolicy)
			case args[0] == "get" && args[1] == "networkpolicies" && args[3] == k8sSandboxNS:
				return answer(f.sandboxPolicies)
			case args[0] == "get" && args[1] == "rolebindings":
				return answer(f.roleBindings)
			case args[0] == "get" && args[1] == "clusterrolebindings":
				return answer(f.clusterRoleBindings)
			case args[0] == "get" && args[1] == "role":
				return answer(f.roles[args[4]+"/"+args[2]])
			case args[0] == "get" && args[1] == "clusterrole":
				return answer(f.roles[args[2]])
			case args[0] == "get" && args[1] == "runtimeclass":
				if !f.runtimeClasses[args[2]] {
					return nil, errors.New(`Error from server (NotFound): runtimeclasses.node.k8s.io "` + args[2] + `" not found`)
				}
				return []byte("runtimeclass.node.k8s.io/" + args[2]), nil
			case args[0] == "get" && args[1] == "validatingadmissionpolicies":
				return answer(f.admissionPolicies)
			case args[0] == "get" && args[1] == "validatingadmissionpolicybindings":
				return answer(f.admissionBindings)
			case args[0] == "get" && args[1] == "networkpolicies":
				return []byte(f.policies), f.policiesErr
			case args[0] == "get" && args[1] == "endpointslices":
				return answer(f.apiEndpoints)
			case args[0] == "get" && args[1] == "namespace":
				return answer(f.namespaces[args[2]])
			case args[0] == "get" && args[1] == "nodes":
				return answer(f.nodes)
			case args[0] == "get" && args[1] == "gateways.gateway.networking.k8s.io":
				return answer(f.gateways[args[4]+"/"+args[2]])
			case args[0] == "get" && strings.HasSuffix(args[1], "routes.gateway.networking.k8s.io"):
				if err := f.routesErr[args[1]]; err != nil {
					return nil, err
				}
				list, ok := f.routes[args[1]]
				if !ok {
					return nil, errors.New(`kubectl get: error: the server doesn't have a resource type "` + strings.Split(args[1], ".")[0] + `"`)
				}
				return []byte(list), nil
			}
			return nil, errors.New("unexpected kubectl " + strings.Join(args, " "))
		},
		aws: func(_ context.Context, args ...string) ([]byte, error) {
			f.awsCalls = append(f.awsCalls, strings.Join(args, " "))
			return []byte(f.awsOut), f.awsErr
		},
		cosign: func(_ context.Context, image string) error {
			f.signed = append(f.signed, image)
			return f.cosignErr[image]
		},
		probe: func(_ context.Context, image, runtime, command string) (string, error) {
			f.commands = append(f.commands, runtime+" "+image+" "+command)
			if err := f.probeErrs[runtime]; err != nil {
				return "", err
			}
			return f.run(runtime, command)
		},
		hold: func(_ context.Context, image, runtime, zone string) (*k8sHeld, error) {
			f.holds = append(f.holds, strings.TrimSpace(runtime+" "+image+" "+zone))
			if err := f.probeErrs[runtime]; err != nil {
				return nil, err
			}
			if f.made > 0 && f.secondErr != nil {
				return nil, f.secondErr
			}
			f.made++
			pod := fmt.Sprintf("probe-%d", f.made)
			return &k8sHeld{pod: pod,
				run: func(_ context.Context, command string) (string, error) {
					f.commands = append(f.commands, runtime+" "+image+" "+command)
					return f.run(runtime, command)
				},
				release: func() { f.released = append(f.released, pod) },
			}, nil
		},
	}
}

// runtimeDryDefault is the chart's RuntimeClass policy on a dry-run
// create: a pod with no class is refused, and one that names a class is
// admitted as written.
func (f *fakeK8s) runtimeDryDefault(stdin []byte) ([]byte, error) {
	var pod struct {
		Spec struct {
			RuntimeClassName string `json:"runtimeClassName"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(stdin, &pod); err != nil {
		return nil, err
	}
	if pod.Spec.RuntimeClassName == "" {
		return nil, errors.New(`kubectl create --dry-run=server -o json -f -: Error from server (Forbidden): error when creating "STDIN": pods "x" is forbidden: ValidatingAdmissionPolicy 'aerolvm-sandbox-runtime-class' with binding 'aerolvm-sandbox-runtime-class' denied request: AerolVM sandbox pods in aerolvm-sandboxes must name one of the RuntimeClasses gvisor, runc`)
	}
	return stdin, nil
}

// run is what a probe sandbox prints for command.
func (f *fakeK8s) run(runtime, command string) (string, error) {
	if strings.Contains(command, k8sCrossMarker) {
		return f.crossOut, f.crossErr
	}
	return f.probeOut[runtime], f.probeErr
}

func k8sResults(checks []k8sCheck) map[string]string {
	out := map[string]string{}
	for _, c := range checks {
		out[c.Name] = c.Result + ": " + c.Detail
	}
	return out
}

var k8sOpts = k8sVerifyOptions{namespace: "aerolvm", release: "aerolvm", probeImage: "alpine:3.20", probeRuntimes: []string{"docker", "gvisor"}}

func TestK8sVerifyPasses(t *testing.T) {
	f := goodK8s()
	checks := k8sVerify(context.Background(), f.env(), k8sOpts)
	for _, c := range checks {
		if c.Result != k8sPass {
			t.Fatalf("%s: %s %s", c.Name, c.Result, c.Detail)
		}
	}
	// No Gateway API in this cluster, so no route checks; one namespace, so
	// no release namespace check.
	if len(checks) != 13 {
		t.Fatalf("%d checks, want 13: %+v", len(checks), checks)
	}
	// The chart sets no runtime here: sandboxd offers docker alone.
	if got := k8sResults(checks)[k8sRuleRuntimes]; got != "pass: (single mode) (1): docker" {
		t.Fatalf("runtimes = %q", got)
	}
	if got := k8sResults(checks)[k8sRulePrivilegeMode]; got != "pass: (single mode): single 1" {
		t.Fatalf("privilege mode = %q", got)
	}
	if strings.Join(f.signed, ",") != "ghcr.io/aerol-ai/aerolvm-runtime:v1,ghcr.io/aerol-ai/aerolvm:v1" {
		t.Fatalf("signatures checked for %v, want each image once", f.signed)
	}
	// Only the worker's machine is read, in its own region.
	if len(f.awsCalls) != 1 || f.awsCalls[0] != "ec2 describe-instances --region us-east-1 --output json --instance-ids i-0abc" {
		t.Fatalf("aws calls %q", f.awsCalls)
	}
	if len(f.commands) != 2 || !strings.HasPrefix(f.commands[0], "docker alpine:3.20 ") || !strings.HasPrefix(f.commands[1], "gvisor alpine:3.20 ") {
		t.Fatalf("probes %v", f.commands)
	}
	// The worker's ports, the API server at its Service address and at its
	// own address, and a DNS pod's address.
	for _, target := range []string{"10.244.0.12:2220", "10.244.0.12:21212", "10.200.0.1:2220", "10.200.0.1:21212", "10.96.0.1:443", "172.18.0.2:6443", "10.244.0.3:53"} {
		if !strings.Contains(f.commands[0], target+" ") && !strings.Contains(f.commands[0], target+";") {
			t.Errorf("the probe does not try %s: %s", target, f.commands[0])
		}
	}
	if strings.Contains(f.commands[0], "10.88.0.1") {
		t.Error("the default range was probed although the pod sets its own")
	}
	// No sandbox has IPv6, and a pod with no address yet has nothing to try.
	if strings.Contains(f.commands[0], "fd00::") || strings.Contains(f.commands[0], " :53") {
		t.Errorf("an IPv6 or empty address was probed: %s", f.commands[0])
	}
}

// A worker in privilege mode split (plans/security-gaps-m1-m4.md M1 PR 11)
// mounts one machine folder: /sys/fs/cgroup, read only, in its agent
// alone, which is not privileged. Any other shape of that mount is a host
// folder like any other. The privilege mode is reported per pool, mixed
// pools included: they are the normal state while a switch rolls through.
func TestK8sVerifySplitWorker(t *testing.T) {
	const view = `{"name":"host-cgroup","hostPath":{"path":"/sys/fs/cgroup"}}`
	split := func(agentMount, runtimeMount string, privileged bool) string {
		s := strings.Replace(k8sGoodPods, `{"name":"netns","emptyDir":{}}`, view, 1)
		s = strings.Replace(s, `"securityContext":{"privileged":true},
       "env":[`, fmt.Sprintf(`"securityContext":{"privileged":%t},"volumeMounts":[%s],
       "env":[{"name":"SB_PRIVILEGE_MODE","value":"split"},`, privileged, agentMount), 1)
		if runtimeMount != "" {
			s = strings.Replace(s, `"securityContext":{"privileged":true}},`, `"securityContext":{"privileged":true},"volumeMounts":[`+runtimeMount+`]},`, 1)
		}
		return s
	}
	const ro = `{"name":"host-cgroup","mountPath":"/sys/fs/cgroup","readOnly":true}`
	for _, tc := range []struct {
		name, pods, mounts, mode string
	}{
		{"the split agent's view", split(ro, "", false), "pass: /sys/fs/cgroup read only in the agent of aerolvm-0", "pass: (single mode): split 1"},
		{"written to", split(`{"name":"host-cgroup","mountPath":"/sys/fs/cgroup"}`, "", false), "fail: aerolvm-0: host-cgroup (/sys/fs/cgroup)", ""},
		{"elsewhere", split(`{"name":"host-cgroup","mountPath":"/host","readOnly":true}`, "", false), "fail: aerolvm-0: host-cgroup", ""},
		{"a privileged agent", split(ro, "", true), "fail: aerolvm-0: host-cgroup", ""},
		{"the runtime too", split(ro, ro, false), "fail: aerolvm-0: host-cgroup", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodK8s()
			f.pods = tc.pods
			got := k8sResults(k8sVerify(context.Background(), f.env(), k8sOpts))
			if !strings.HasPrefix(got[k8sRuleNoHostMounts], tc.mounts) {
				t.Errorf("host mounts = %q, want %q", got[k8sRuleNoHostMounts], tc.mounts)
			}
			if tc.mode != "" && got[k8sRulePrivilegeMode] != tc.mode {
				t.Errorf("privilege mode = %q, want %q", got[k8sRulePrivilegeMode], tc.mode)
			}
		})
	}
	worker := func(name, pool, mode string) k8sPod {
		var p k8sPod
		p.Metadata.Name = name
		p.Metadata.Labels = map[string]string{k8sComponent: "worker", "aerolvm.io/pool": pool}
		c := k8sContainer{Name: "agent"}
		if mode != "" {
			c.Env = append(c.Env, k8sEnvVar{Name: "SB_PRIVILEGE_MODE", Value: mode})
		}
		p.Spec.Containers = []k8sContainer{c}
		return p
	}
	var server k8sPod
	server.Metadata.Labels = map[string]string{k8sComponent: "server"}
	got := k8sPrivilegeModes([]k8sPod{worker("a", "gpu", "split"), worker("b", "general", "split"), worker("c", "general", ""), server, worker("d", "general", "single")})
	if got.Result != k8sPass || got.Detail != "general: split 1, single 2; gpu: split 1" {
		t.Errorf("mixed pools = %+v", got)
	}
	if got := k8sPrivilegeModes([]k8sPod{server}); got.Result != k8sSkip {
		t.Errorf("no workers = %+v", got)
	}
}

// The k8sWorkerPod markers for settings the pod spec does not show.
const (
	k8sFromSecret = "<from a Secret>"
	k8sEnvFrom    = "<envFrom>"
)

// k8sWorkerPod is a worker pod in pool ("" for single mode) whose agent
// sets env, given as name, value pairs. The value k8sFromSecret sets the
// name from a Secret (valueFrom); the name k8sEnvFrom, with a ConfigMap's
// name as its value, makes the agent load that ConfigMap whole (envFrom).
func k8sWorkerPod(name, pool string, env ...string) k8sPod {
	var p k8sPod
	p.Metadata.Name = name
	p.Metadata.Labels = map[string]string{k8sComponent: "worker"}
	if pool != "" {
		p.Metadata.Labels["aerolvm.io/pool"] = pool
	}
	c := k8sContainer{Name: "agent"}
	for i := 0; i+1 < len(env); i += 2 {
		switch {
		case env[i] == k8sEnvFrom:
			if err := json.Unmarshal([]byte(`[{"configMapRef":{"name":"`+env[i+1]+`"}}]`), &c.EnvFrom); err != nil {
				panic(err)
			}
		case env[i+1] == k8sFromSecret:
			from := json.RawMessage(`{"secretKeyRef":{"name":"worker-settings","key":"` + env[i] + `"}}`)
			c.Env = append(c.Env, k8sEnvVar{Name: env[i], ValueFrom: &from})
		default:
			c.Env = append(c.Env, k8sEnvVar{Name: env[i], Value: env[i+1]})
		}
	}
	// Another container's settings are not the agent's.
	p.Spec.Containers = []k8sContainer{{Name: "runtime", Env: c.Env[:0:0]}, c}
	return p
}

// Each worker pool's runtimes and Firecracker backend (plan §11), worked
// out from the agent's settings by sandboxd's own rule: a switch adds its
// runtime to the pool's list, a listed runtime whose switch is off is not
// offered, and the last value of a setting set twice is the one read.
// Workers of one pool that differ are listed apart. It only reports.
func TestK8sPoolRuntimes(t *testing.T) {
	worker := k8sWorkerPod
	kvm := []string{"SB_NODE_ROLE", "worker", "SB_HOST_RUNTIMES", "docker,gvisor", "SB_ENABLE_FIRECRACKER", "true"}
	nitro := []string{"SB_HOST_RUNTIMES", "gvisor", "SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro",
		"SB_FIRECRACKER_NITRO_MODE", "confidential"}
	var server k8sPod
	server.Metadata.Labels = map[string]string{k8sComponent: "server"}
	for _, tc := range []struct {
		name string
		pods []k8sPod
		want k8sCheck
	}{
		{"no workers", []k8sPod{server}, k8sCheck{Result: k8sSkip, Detail: "no worker pods"}},
		{"a single-mode worker with nothing switched on", []k8sPod{worker("w", "")}, k8sCheck{Result: k8sPass, Detail: "(single mode) (1): docker"}},
		{"KVM and confidential Nitro pools", []k8sPod{worker("a", "kvm", kvm...), worker("b", "kvm", kvm...), worker("c", "nitro", nitro...), server},
			k8sCheck{Result: k8sPass, Detail: "kvm (2): docker,gvisor,firecracker, Firecracker on kvm; nitro (1): gvisor,firecracker-nitro, Firecracker on nitro, confidential"}},
		{"a pool mid-change, a list overridden, a switch off", []k8sPod{
			worker("a", "general", "SB_HOST_RUNTIMES", "docker,gvisor,wasm"),
			worker("b", "general", "SB_HOST_RUNTIMES", "docker,gvisor,wasm", "SB_ENABLE_WASM", "true"),
			worker("c", "general", "SB_HOST_RUNTIMES", "docker", "SB_HOST_RUNTIMES", "docker,gvisor,wasm", "SB_ENABLE_WASM", "true")},
			k8sCheck{Result: k8sPass, Detail: "general (1): docker,gvisor; general (2): docker,gvisor,wasm"}},
	} {
		got := k8sPoolRuntimes(tc.pods)
		if got.Name != k8sRuleRuntimes || got.Result != tc.want.Result || got.Detail != tc.want.Detail {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

const (
	k8sPolicyCheck     = k8sRuleEgress
	k8sPrivilegedCheck = k8sRulePrivileged
	k8sWorkerNSCheck   = k8sRuleWorkerNS
	k8sReleaseNSCheck  = k8sRuleReleaseNS
	k8sAPICheck        = k8sRuleNoAPI
)

func TestK8sVerifyFailures(t *testing.T) {
	podsWith := func(edit func(string) string) string { return edit(k8sGoodPods) }
	// with is a clean install with one thing changed.
	with := func(edit func(*fakeK8s)) *fakeK8s {
		f := goodK8s()
		edit(f)
		return f
	}
	policiesWith := func(old, repl string) *fakeK8s {
		return with(func(f *fakeK8s) { f.policies = strings.Replace(k8sGoodPolicies, old, repl, 1) })
	}
	for _, tc := range []struct {
		name  string
		f     *fakeK8s
		check string
		want  string
	}{
		{name: "kubectl cannot list", f: &fakeK8s{podsErr: errors.New("forbidden")}, check: "AerolVM pods found", want: "fail: forbidden"},
		{name: "no pods", f: &fakeK8s{pods: `{"items":[]}`}, check: "AerolVM pods found", want: "fail: no pods labelled"},
		{name: "not JSON", f: &fakeK8s{pods: `nope`}, check: "AerolVM pods found", want: "fail: kubectl output"},
		{name: "a host folder", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"netns","emptyDir":{}}`, `{"name":"netns","hostPath":{"path":"/run/netns"}}`, 1)
		})}, check: k8sRuleNoHostMounts, want: "fail: aerolvm-0: netns (/run/netns)"},
		{name: "the token mounted", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `"automountServiceAccountToken":false,`, ``, 1)
		})}, check: "no Kubernetes API credential in the pods", want: "fail: aerolvm-0: automountServiceAccountToken is not false"},
		{name: "a projected token", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"containerd","emptyDir":{}}`, `{"name":"kube-api-access","projected":{"sources":[{"serviceAccountToken":{"path":"token"}}]}}`, 1)
		})}, check: "no Kubernetes API credential in the pods", want: "fail: aerolvm-0: volume kube-api-access holds a service account token"},
		// A joining pod's proof for the operator (§15.2) is for the
		// operator's audience alone: the API server refuses it.
		{name: "a join identity token", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"containerd","emptyDir":{}}`, `{"name":"join-identity","projected":{"sources":[{"serviceAccountToken":{"audience":"aerolvm.io/join","expirationSeconds":600,"path":"token"}}]}}`, 1)
		})}, check: "no Kubernetes API credential in the pods", want: "pass"},
		// AWS's token for the node's IAM role (IRSA), which EKS adds to a
		// pod under an annotated service account: the API server refuses it.
		{name: "an IRSA token", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"containerd","emptyDir":{}}`, `{"name":"aws-iam-token","projected":{"sources":[{"serviceAccountToken":{"audience":"sts.amazonaws.com","expirationSeconds":86400,"path":"token"}}]}}`, 1)
		})}, check: "no Kubernetes API credential in the pods", want: "pass"},
		{name: "a token for the API server's audience", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"containerd","emptyDir":{}}`, `{"name":"join-identity","projected":{"sources":[{"serviceAccountToken":{"audience":"https://kubernetes.default.svc","path":"token"}}]}}`, 1)
		})}, check: "no Kubernetes API credential in the pods", want: "fail: aerolvm-0: volume join-identity holds a service account token"},
		{name: "a Secret volume with every key", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `,"items":[{"key":"tls.crt","path":"tls.crt"},{"key":"tls.key","path":"tls.key"}]`, ``, 1)
		})}, check: "no DNS provider token in the pods", want: "fail: aerolvm-0: volume edge-tls mounts every key of Secret aerolvm-edge-tls"},
		{name: "a Secret volume with another key", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"key":"tls.key","path":"tls.key"}`, `{"key":"api-token","path":"token"}`, 1)
		})}, check: "no DNS provider token in the pods", want: "fail: aerolvm-0: volume edge-tls mounts key api-token of Secret aerolvm-edge-tls"},
		{name: "a projected Secret", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"containerd","emptyDir":{}}`, `{"name":"creds","projected":{"sources":[{"secret":{"name":"route53","items":[{"key":"secret-access-key"}]}}]}}`, 1)
		})}, check: "no DNS provider token in the pods", want: "fail: aerolvm-0: volume creds mounts key secret-access-key of Secret route53"},
		{name: "a provider token in the environment", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"SB_ROUTE_DNS_ADDR"`, `{"name":"CLOUDFLARE_API_TOKEN","value":"x"},{"name":"SB_ROUTE_DNS_ADDR"`, 1)
		})}, check: "no DNS provider token in the pods", want: "fail: aerolvm-0/agent: environment variable CLOUDFLARE_API_TOKEN"},
		{name: "Caddy's DNS token in an init container", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `"containers":[`, `"initContainers":[{"name":"setup","image":"ghcr.io/aerol-ai/aerolvm:v1","env":[{"name":"SB_DNS_API_TOKEN","value":"x"}]}],"containers":[`, 1)
		})}, check: "no DNS provider token in the pods", want: "fail: aerolvm-0/setup: environment variable SB_DNS_API_TOKEN"},
		{name: "a Secret loaded whole", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `{"name":"egress","image":"ghcr.io/aerol-ai/aerolvm:v1",`, `{"name":"egress","image":"ghcr.io/aerol-ai/aerolvm:v1","envFrom":[{"configMapRef":{"name":"settings"}},{"secretRef":{"name":"dns"}}],`, 1)
		})}, check: "no DNS provider token in the pods", want: "fail: aerolvm-0/egress: Secret dns loaded whole into the environment"},
		{name: "an unsigned init container image", f: &fakeK8s{pods: podsWith(func(s string) string {
			return strings.Replace(s, `"containers":[`, `"initContainers":[{"name":"setup","image":"ghcr.io/x/setup:v1"}],"containers":[`, 1)
		}), cosignErr: map[string]error{"ghcr.io/x/setup:v1": errors.New("no signatures found")}}, check: "images signed by the AerolVM release workflow", want: "fail: ghcr.io/x/setup:v1 (no signatures found)"},
		{name: "an unsigned image", f: &fakeK8s{pods: k8sGoodPods, cosignErr: map[string]error{"ghcr.io/aerol-ai/aerolvm:v1": errors.New("no signatures found")}}, check: "images signed by the AerolVM release workflow", want: "fail: ghcr.io/aerol-ai/aerolvm:v1 (no signatures found)"},
		{name: "a sandbox reaches the API", f: with(func(f *fakeK8s) { f.probeOut = map[string]string{"gvisor": "10.244.0.12:21212\n10.96.0.1:443\n"} }), check: "a gvisor sandbox cannot reach the worker, another pod or the Kubernetes API", want: "fail: reached 10.244.0.12:21212, 10.96.0.1:443"},
		{name: "a sandbox reaches a pod", f: with(func(f *fakeK8s) { f.probeOut = map[string]string{"docker": "10.244.0.3:53\n"} }), check: "a docker sandbox cannot reach the worker, another pod or the Kubernetes API", want: "fail: reached 10.244.0.3:53"},
		{name: "the probe cannot run", f: with(func(f *fakeK8s) { f.probeErr = errors.New("not logged in") }), check: "a docker sandbox cannot reach the worker, another pod or the Kubernetes API", want: "fail: probe: not logged in"},
		{name: "no DNS pod to probe", f: with(func(f *fakeK8s) { f.dnsPods = "" }), check: "another pod's address to probe", want: "skip: no cluster DNS pod"},
		{name: "DNS pods not JSON", f: with(func(f *fakeK8s) { f.dnsPods = "nope" }), check: "another pod's address to probe", want: "skip: no cluster DNS pod"},

		// C24: the worker pod's egress NetworkPolicy.
		{name: "policies cannot be listed", f: with(func(f *fakeK8s) { f.policiesErr = errors.New("forbidden") }), check: k8sPolicyCheck, want: "fail: forbidden"},
		{name: "policies not JSON", f: with(func(f *fakeK8s) { f.policies = "nope" }), check: k8sPolicyCheck, want: "fail: kubectl output"},
		{name: "no policy", f: with(func(f *fakeK8s) { f.policies = `{"items":[]}` }), check: k8sPolicyCheck, want: "fail: aerolvm-0: no NetworkPolicy limits its egress"},
		{name: "a policy for other pods", f: policiesWith(`"app.kubernetes.io/component":"worker"}},`, `"app.kubernetes.io/component":"gateway"}},`), check: k8sPolicyCheck, want: "fail: aerolvm-0: no NetworkPolicy limits its egress"},
		{name: "an ingress-only policy", f: policiesWith(`"policyTypes":["Egress"],`, `"policyTypes":["Ingress"],`), check: k8sPolicyCheck, want: "fail: aerolvm-0: no NetworkPolicy limits its egress"},
		{name: "a rule open to every address", f: policiesWith(`{"to":[{"ipBlock":{"cidr":"10.50.0.0/16"}},`, `{"ports":[{"port":443}]},{"to":[`), check: k8sPolicyCheck, want: "fail: aerolvm-0: NetworkPolicy aerolvm-worker-egress lets the pod reach every address"},
		{name: "the internet rule with no except", f: policiesWith(`,"except":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10","169.254.0.0/16","10.96.0.1/32"]`, ``), check: k8sPolicyCheck, want: "fail: aerolvm-0: NetworkPolicy aerolvm-worker-egress lets the pod reach 10.0.0.0/8 (ipBlock 0.0.0.0/0)"},
		{name: "the internet rule keeps a pod range open", f: policiesWith(`"100.64.0.0/10",`, ``), check: k8sPolicyCheck, want: "fail: aerolvm-0: NetworkPolicy aerolvm-worker-egress lets the pod reach 100.64.0.0/10 (ipBlock 0.0.0.0/0)"},
		{name: "a whole private range opened", f: policiesWith(`"cidr":"10.50.0.0/16"`, `"cidr":"172.16.0.0/12"`), check: k8sPolicyCheck, want: "fail: aerolvm-0: NetworkPolicy aerolvm-worker-egress lets the pod reach 172.16.0.0/12 (ipBlock 172.16.0.0/12)"},
		{name: "IPv6 opened with its private range", f: policiesWith(`"cidr":"10.50.0.0/16"`, `"cidr":"::/0"`), check: k8sPolicyCheck, want: "fail: aerolvm-0: NetworkPolicy aerolvm-worker-egress lets the pod reach fc00::/7 (ipBlock ::/0)"},
		{name: "every pod in the cluster", f: policiesWith(`{"ipBlock":{"cidr":"10.50.0.0/16"}}`, `{"namespaceSelector":{}}`), check: k8sPolicyCheck, want: "fail: aerolvm-0: NetworkPolicy aerolvm-worker-egress lets the pod reach every pod in the cluster"},
		{name: "no worker pod", f: with(func(f *fakeK8s) {
			f.pods = strings.Replace(k8sGoodPods, `,"app.kubernetes.io/component":"worker"`, ``, 1)
		}), check: k8sPolicyCheck, want: "fail: no worker pod"},

		// P8 Phase 2: privilege only where the plan puts it.
		{name: "a privileged egress container", f: with(func(f *fakeK8s) {
			f.pods = strings.Replace(k8sGoodPods, `"securityContext":{"privileged":false}`, `"securityContext":{"privileged":true}`, 1)
		}), check: k8sPrivilegedCheck, want: "fail: aerolvm/aerolvm-0/egress is privileged; only runtime and agent may be"},
		{name: "a privileged init container in the worker", f: with(func(f *fakeK8s) {
			f.pods = strings.Replace(k8sGoodPods, `"containers":[`, `"initContainers":[{"name":"runtime","image":"ghcr.io/aerol-ai/aerolvm:v1","securityContext":{"privileged":true}}],"containers":[`, 1)
		}), check: k8sPrivilegedCheck, want: "fail: aerolvm/aerolvm-0/runtime is privileged; only runtime and agent may be"},
		{name: "a privileged pod that is not a worker", f: with(func(f *fakeK8s) {
			f.pods = strings.Replace(k8sGoodPods, `"app.kubernetes.io/component":"worker"}},
  "spec":{`, `"app.kubernetes.io/component":"gateway"}},
  "spec":{`, 1)
		}), check: k8sPrivilegedCheck, want: "fail: aerolvm/aerolvm-0/runtime is privileged in a pod that is not a worker"},
		{name: "the namespace has no Pod Security label", f: with(func(f *fakeK8s) { f.namespaces["aerolvm"] = `{"metadata":{}}` }),
			check: k8sWorkerNSCheck, want: "fail: namespace aerolvm has no pod-security.kubernetes.io/enforce label; set it to privileged"},
		{name: "the namespace enforces baseline", f: with(func(f *fakeK8s) { f.namespaces["aerolvm"] = k8sNamespaceLabelled("baseline") }),
			check: k8sWorkerNSCheck, want: "fail: namespace aerolvm enforces baseline, not privileged"},
		{name: "the namespace cannot be read", f: with(func(f *fakeK8s) { f.namespaces = nil }), check: k8sWorkerNSCheck, want: "fail: forbidden"},
		{name: "the namespace not JSON", f: with(func(f *fakeK8s) { f.namespaces["aerolvm"] = "nope" }), check: k8sWorkerNSCheck, want: "fail: kubectl output"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := k8sResults(k8sVerify(context.Background(), tc.f.env(), k8sOpts))[tc.check]
			if !strings.HasPrefix(got, tc.want) {
				t.Fatalf("%s = %q, want %q", tc.check, got, tc.want)
			}
		})
	}
}

// A cluster-mode install (§7): the chart's operator and the operator's
// server and gateway in the release namespace, and a worker in its own
// namespace. The chart labels its pods with the release, the operator with
// the AerolCluster's name. Only the operator holds a Kubernetes API token.
const (
	k8sClusterPods = `{"items":[
 {"metadata":{"name":"aerolvm-operator-7d9","labels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"aerolvm","app.kubernetes.io/component":"operator"}},
  "spec":{"serviceAccountName":"aerolvm-operator","containers":[{"name":"operator","image":"ghcr.io/aerol-ai/aerolvm-operator:v1"}]},"status":{"podIP":"10.244.1.2"}},
 {"metadata":{"name":"prod-server-0","labels":{"app.kubernetes.io/name":"aerolvm","aerolvm.io/cluster":"prod","app.kubernetes.io/component":"server"}},
  "spec":{"automountServiceAccountToken":false,"containers":[{"name":"server","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":7946}],"securityContext":{"privileged":false}}]},"status":{"podIP":"10.244.1.3"}},
 {"metadata":{"name":"prod-gateway-abc","labels":{"app.kubernetes.io/name":"aerolvm","aerolvm.io/cluster":"prod","app.kubernetes.io/component":"gateway"}},
  "spec":{"automountServiceAccountToken":false,"containers":[{"name":"gateway","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":21212}]}]},"status":{"podIP":"10.244.1.4"}}]}`
	k8sClusterWorkers = `{"items":[
 {"metadata":{"name":"prod-worker-a","labels":{"app.kubernetes.io/name":"aerolvm","aerolvm.io/cluster":"prod","app.kubernetes.io/component":"worker"}},
  "spec":{"nodeName":"ip-10-0-2-7.eu-west-1.compute.internal","automountServiceAccountToken":false,
    "volumes":[{"name":"join","secret":{"secretName":"prod-worker-a-join","items":[{"key":"join_url","path":"join_url"},{"key":"token","path":"token"},{"key":"ca_cert_hash","path":"ca_cert_hash"}]}}],
    "containers":[
    {"name":"runtime","image":"ghcr.io/aerol-ai/aerolvm-runtime:v1","securityContext":{"privileged":true}},
    {"name":"agent","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":21212}],"securityContext":{"privileged":true},
     "env":[{"name":"SB_NODE_ROLE","value":"worker"},{"name":"SB_HOST_RUNTIMES","value":"docker,gvisor"},{"name":"SB_ENABLE_FIRECRACKER","value":"true"},
       {"name":"SB_HOST_RUNTIMES","value":"gvisor"}]},
    {"name":"edge","image":"ghcr.io/aerol-ai/aerolvm-edge:v1"}]},
  "status":{"podIP":"10.244.2.9"}}]}`
	k8sClusterWorkerPolicy = `{"items":[{"metadata":{"name":"prod-worker-egress"},"spec":{
  "podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod","app.kubernetes.io/component":"worker"}},
  "policyTypes":["Egress"],
  "egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-system"}},"podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod"}}}]},
    {"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10","169.254.0.0/16"]}}]}]}},
 {"metadata":{"name":"prod-worker-ingress"},"spec":{
  "podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod","app.kubernetes.io/component":"worker"}},
  "policyTypes":["Ingress"],
  "ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-system"}},"podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod"}}},
      {"podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod","app.kubernetes.io/component":"worker"}}}]},
    {"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}},{"ipBlock":{"cidr":"10.50.0.0/16"}},{"ipBlock":{"cidr":"nope"}}],"ports":[{"port":21212}]}]}}]}`
	// The release namespace's policies: the servers' ingress wall.
	k8sClusterReleasePolicy = `{"items":[{"metadata":{"name":"prod-server-ingress"},"spec":{
  "podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod","app.kubernetes.io/component":"server"}},
  "policyTypes":["Ingress"],
  "ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-system"}},"podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod"}}}]}]}}]}`
	k8sClusterIMDS = `{"Reservations":[{"Instances":[{"InstanceId":"i-0w1","MetadataOptions":{"HttpTokens":"required","HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"}}]}]}`
)

// The bank's Gateway in front (§7.1): the API host ends TLS, sandbox links
// pass through, another app's TLS listener ends TLS, and SSH is plain TCP.
const (
	k8sBankGateway = `{"spec":{"listeners":[
  {"name":"https","hostname":"api.example.com","port":443,"protocol":"HTTPS","tls":{"mode":"Terminate"}},
  {"name":"links","hostname":"*.sbx.example.com","port":443,"protocol":"TLS","tls":{"mode":"Passthrough"}},
  {"name":"other-app","hostname":"*.other.example.com","port":443,"protocol":"TLS"},
  {"name":"ssh","port":22,"protocol":"TCP"}]}}`
	k8sAccepted = `{"type":"Accepted","status":"True","reason":"Accepted"},{"type":"ResolvedRefs","status":"True","reason":"ResolvedRefs"}`

	k8sHTTPRoutes = "httproutes.gateway.networking.k8s.io"
	k8sTLSRoutes  = "tlsroutes.gateway.networking.k8s.io"
	k8sTCPRoutes  = "tcproutes.gateway.networking.k8s.io"
)

// k8sRouteJSON is a route list with one route on one parent, as kubectl
// prints it, with the given status conditions for that parent.
func k8sRouteJSON(name, parent, hostnames, conditions string) string {
	return `{"items":[{"metadata":{"name":"` + name + `","namespace":"aerolvm-system"},"spec":{"parentRefs":[` + parent + `],"hostnames":[` + hostnames + `]},` +
		`"status":{"parents":[{"parentRef":` + parent + `,"controllerName":"example.com/gw","conditions":[` + conditions + `]}]}}]}`
}

// clusterK8s is a clean cluster-mode install behind the bank's Gateway.
func clusterK8s() *fakeK8s {
	f := goodK8s()
	f.roleBindings, f.clusterRoleBindings, f.roles = k8sOperatorBindings, k8sOperatorClusterBindings, k8sOperatorRoles()
	f.pods, f.workerPods, f.workerPolicy = k8sClusterPods, k8sClusterWorkers, k8sClusterWorkerPolicy
	f.policies = k8sClusterReleasePolicy
	f.namespaces = map[string]string{"aerolvm-system": k8sNamespaceLabelled("restricted"), k8sWorkerNS: k8sNamespaceLabelled("privileged")}
	f.nodes = "ip-10-0-2-7.eu-west-1.compute.internal\taws:///eu-west-1b/i-0w1\n"
	f.awsOut = k8sClusterIMDS
	f.routes = map[string]string{
		k8sHTTPRoutes: k8sRouteJSON("prod-api", `{"name":"bank-gw","namespace":"infra","sectionName":"https"}`, `"api.example.com"`, k8sAccepted),
		k8sTLSRoutes:  k8sRouteJSON("prod-links", `{"name":"bank-gw","namespace":"infra"}`, `"*.sbx.example.com"`, k8sAccepted),
		k8sTCPRoutes:  k8sRouteJSON("prod-ssh", `{"name":"bank-gw","namespace":"infra","sectionName":"ssh"}`, ``, k8sAccepted),
	}
	f.gateways = map[string]string{"infra/bank-gw": k8sBankGateway}
	return f
}

var k8sClusterOpts = k8sVerifyOptions{namespace: "aerolvm-system", workerNamespace: k8sWorkerNS, release: "aerolvm", cluster: "prod",
	probeImage: "alpine:3.20", probeRuntimes: []string{"docker", "gvisor"}}

func TestK8sVerifyClusterModePasses(t *testing.T) {
	f := clusterK8s()
	checks := k8sVerify(context.Background(), f.env(), k8sClusterOpts)
	for _, c := range checks {
		if c.Result != k8sPass {
			t.Errorf("%s: %s %s", c.Name, c.Result, c.Detail)
		}
	}
	got := k8sResults(checks)
	if len(checks) != 19 || got[k8sReleaseNSCheck] == "" || got[k8sRoutesAccepted] == "" || got[k8sLinksPassthrough] == "" {
		t.Fatalf("%d checks: %+v", len(checks), checks)
	}
	for check, want := range map[string]string{
		"AerolVM pods found": "pass: 4 pod(s)",
		k8sAPICheck:          "pass: the 1 operator pod(s) hold one by design",
		k8sPrivilegedCheck:   "pass: 1 worker pod(s) in namespace aerolvm-workers",
		k8sPolicyCheck:       "pass: prod-worker-a (prod-worker-egress)",
		k8sRuleIngress:       "pass: prod-worker-a (prod-worker-ingress)",
		k8sRuleServerIngress: "pass: prod-server-0 (prod-server-ingress)",
		k8sIMDSCheck:         "pass: 1 EC2 instance(s)",
		// The operator set the pool's list after the chart's: the last value
		// is the one sandboxd reads, and the switch adds Firecracker.
		k8sRuleRuntimes:     "pass: (single mode) (1): gvisor,firecracker, Firecracker on kvm",
		k8sRoutesAccepted:   "pass: HTTPRoute prod-api, TLSRoute prod-links, TCPRoute prod-ssh",
		k8sLinksPassthrough: "pass: Gateway infra/bank-gw listener links",
		"images signed by the AerolVM release workflow": "pass: ghcr.io/aerol-ai/aerolvm-edge:v1, ghcr.io/aerol-ai/aerolvm-operator:v1",
	} {
		if !strings.HasPrefix(got[check], want) {
			t.Errorf("%s = %q, want %q", check, got[check], want)
		}
	}
	// Every AerolVM pod's ports are probed; the sandbox bridge only once.
	probe := f.commands[0]
	for _, target := range []string{"10.244.1.3:7946", "10.244.1.4:21212", "10.244.2.9:21212", "10.88.0.1:21212"} {
		if !strings.Contains(probe, target) {
			t.Errorf("the probe does not try %s: %s", target, probe)
		}
	}
	if strings.Count(probe, "10.88.0.1:2220") != 1 || strings.Contains(probe, "10.88.0.1:7946") {
		t.Errorf("the bridge is probed per pod: %s", probe)
	}
}

func TestK8sVerifyClusterModeFailures(t *testing.T) {
	with := func(edit func(*fakeK8s)) *fakeK8s {
		f := clusterK8s()
		edit(f)
		return f
	}
	for _, tc := range []struct {
		name, check, want string
		f                 *fakeK8s
	}{
		{name: "a privileged server", check: k8sPrivilegedCheck, want: "fail: aerolvm-system/prod-server-0/server is privileged outside the worker namespace aerolvm-workers",
			f: with(func(f *fakeK8s) {
				f.pods = strings.Replace(k8sClusterPods, `"privileged":false`, `"privileged":true`, 1)
			})},
		{name: "a server with a token", check: k8sAPICheck, want: "fail: prod-server-0: automountServiceAccountToken is not false",
			f: with(func(f *fakeK8s) {
				f.pods = strings.Replace(k8sClusterPods, `"automountServiceAccountToken":false,`, ``, 1)
			})},
		{name: "an operator pod outside the release namespace", check: k8sAPICheck, want: "fail: prod-worker-a: automountServiceAccountToken is not false",
			f: with(func(f *fakeK8s) {
				f.workerPods = strings.Replace(strings.Replace(k8sClusterWorkers, `"automountServiceAccountToken":false,`, ``, 1),
					`"app.kubernetes.io/component":"worker"`, `"app.kubernetes.io/component":"operator"`, 1)
			})},
		{name: "the release namespace unlabelled", check: k8sReleaseNSCheck, want: "fail: namespace aerolvm-system has no pod-security.kubernetes.io/enforce label; set it to restricted",
			f: with(func(f *fakeK8s) { f.namespaces["aerolvm-system"] = `{"metadata":{}}` })},
		{name: "the release namespace enforces baseline", check: k8sReleaseNSCheck, want: "fail: namespace aerolvm-system enforces baseline, not restricted",
			f: with(func(f *fakeK8s) { f.namespaces["aerolvm-system"] = k8sNamespaceLabelled("baseline") })},
		{name: "the release namespace allows privileged pods", check: k8sReleaseNSCheck, want: "fail: namespace aerolvm-system enforces privileged, not restricted",
			f: with(func(f *fakeK8s) { f.namespaces["aerolvm-system"] = k8sNamespaceLabelled("privileged") })},
		{name: "a join Secret mounted whole", check: k8sRuleNoDNSToken, want: "fail: prod-worker-a: volume join mounts every key of Secret prod-worker-a-join",
			f: with(func(f *fakeK8s) {
				f.workerPods = strings.Replace(k8sClusterWorkers, `,"items":[{"key":"join_url","path":"join_url"},{"key":"token","path":"token"},{"key":"ca_cert_hash","path":"ca_cert_hash"}]`, ``, 1)
			})},
		{name: "another key in a join Secret", check: k8sRuleNoDNSToken, want: "fail: prod-worker-a: volume join mounts key dns-token of Secret prod-worker-a-join",
			f: with(func(f *fakeK8s) {
				f.workerPods = strings.Replace(k8sClusterWorkers, `{"key":"token","path":"token"}`, `{"key":"dns-token","path":"token"}`, 1)
			})},
		{name: "a token key in a Secret that is not a join Secret", check: k8sRuleNoDNSToken, want: "fail: prod-worker-a: volume join mounts key join_url of Secret dns-creds; prod-worker-a: volume join mounts key token of Secret dns-creds",
			f: with(func(f *fakeK8s) {
				f.workerPods = strings.Replace(k8sClusterWorkers, `"secretName":"prod-worker-a-join"`, `"secretName":"dns-creds"`, 1)
			})},
		{name: "the worker namespace enforces restricted", check: k8sWorkerNSCheck, want: "fail: namespace aerolvm-workers enforces restricted, not privileged",
			f: with(func(f *fakeK8s) { f.namespaces[k8sWorkerNS] = k8sNamespaceLabelled("restricted") })},
		{name: "no policy in the worker namespace", check: k8sPolicyCheck, want: "fail: prod-worker-a: no NetworkPolicy limits its egress",
			f: with(func(f *fakeK8s) { f.workerPolicy = `{"items":[]}` })},
		{name: "no policy limits who reaches the servers", check: k8sRuleServerIngress, want: "fail: prod-server-0: no NetworkPolicy limits who reaches it",
			f: with(func(f *fakeK8s) { f.policies = `{"items":[]}` })},
		{name: "a server policy that lets in every pod", check: k8sRuleServerIngress, want: "fail: prod-server-0: NetworkPolicy prod-server-ingress lets every pod in the cluster reach the pod",
			f: with(func(f *fakeK8s) {
				f.policies = strings.Replace(k8sClusterReleasePolicy, `"ingress":[`, `"ingress":[{"from":[{"namespaceSelector":{},"podSelector":{}}]},`, 1)
			})},
		{name: "no policy limits who reaches the worker", check: k8sRuleIngress, want: "fail: prod-worker-a: no NetworkPolicy limits who reaches it",
			f: with(func(f *fakeK8s) {
				f.workerPolicy = strings.Replace(k8sClusterWorkerPolicy, `"policyTypes":["Ingress"]`, `"policyTypes":["Egress"]`, 1)
			})},
		{name: "an ingress rule with no source", check: k8sRuleIngress, want: "fail: prod-worker-a: NetworkPolicy prod-worker-ingress lets every address reach the pod",
			f: with(func(f *fakeK8s) {
				f.workerPolicy = strings.Replace(k8sClusterWorkerPolicy, `"ingress":[`, `"ingress":[{},`, 1)
			})},
		{name: "an ingress rule from every pod", check: k8sRuleIngress, want: "fail: prod-worker-a: NetworkPolicy prod-worker-ingress lets every pod in the cluster reach the pod",
			f: with(func(f *fakeK8s) {
				f.workerPolicy = strings.Replace(k8sClusterWorkerPolicy, `"ingress":[`, `"ingress":[{"from":[{"namespaceSelector":{}}]},`, 1)
			})},
		{name: "an ingress rule from every address", check: k8sRuleIngress, want: "fail: prod-worker-a: NetworkPolicy prod-worker-ingress lets every address reach the pod (ipBlock 0.0.0.0/0)",
			f: with(func(f *fakeK8s) {
				f.workerPolicy = strings.Replace(k8sClusterWorkerPolicy, `{"ipBlock":{"cidr":"10.50.0.0/16"}}`, `{"ipBlock":{"cidr":"0.0.0.0/0"}}`, 1)
			})},
		{name: "a policy with no policyTypes counts for ingress", check: k8sRuleIngress, want: "pass: prod-worker-a (prod-worker-ingress)",
			f: with(func(f *fakeK8s) {
				f.workerPolicy = strings.Replace(k8sClusterWorkerPolicy, `"policyTypes":["Ingress"],`, ``, 1)
			})},
		{name: "the worker namespace's policies unreadable", check: k8sPolicyCheck, want: "fail: forbidden",
			f: with(func(f *fakeK8s) { f.workerPolicy = "" })},
		{name: "the worker pods unreadable", check: "AerolVM pods found", want: "fail: forbidden",
			f: with(func(f *fakeK8s) { f.workerPods = "" })},
		{name: "no pods in either namespace", check: "AerolVM pods found", want: "fail: no pods labelled app.kubernetes.io/name=aerolvm and app.kubernetes.io/instance=aerolvm or aerolvm.io/cluster=prod in namespace aerolvm-system or aerolvm-workers",
			f: with(func(f *fakeK8s) { f.pods, f.workerPods = `{"items":[]}`, `{"items":[]}` })},
		{name: "the IMDS hop limit of 2", check: k8sIMDSCheck, want: "fail: ip-10-0-2-7.eu-west-1.compute.internal (i-0w1): hop limit 2, want 1",
			f: with(func(f *fakeK8s) {
				f.awsOut = strings.Replace(k8sClusterIMDS, `"HttpPutResponseHopLimit":1`, `"HttpPutResponseHopLimit":2`, 1)
			})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := k8sResults(k8sVerify(context.Background(), tc.f.env(), k8sClusterOpts))[tc.check]
			if !strings.HasPrefix(got, tc.want) {
				t.Fatalf("%s = %q, want %q", tc.check, got, tc.want)
			}
		})
	}
}

// The command passes --worker-namespace and --cluster through, and both
// default to single mode's values.
func TestK8sVerifyClusterFlags(t *testing.T) {
	h := newHarness(t)
	f := clusterK8s()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	if code := h.run("k8s", "verify", "--namespace", "aerolvm-system", "--worker-namespace", k8sWorkerNS, "--cluster", "prod"); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	// With neither flag, verify looks for a single-mode install in the
	// release namespace and finds only the chart's operator pod.
	if code := h.run("k8s", "verify", "--namespace", "aerolvm-system", "--json"); code != exitError {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(h.stdout.String(), `"detail": "1 pod(s)"`) {
		t.Fatalf("%s", h.stdout.String())
	}
}

func TestK8sVerifySkipsSignatures(t *testing.T) {
	f := &fakeK8s{pods: k8sGoodPods}
	o := k8sOpts
	o.skipSignatures = true
	got := k8sResults(k8sVerify(context.Background(), f.env(), o))["images signed by the AerolVM release workflow"]
	if !strings.HasPrefix(got, "skip: --skip-signatures") || len(f.signed) != 0 {
		t.Fatalf("got %q, signed %v", got, f.signed)
	}
}

// The command end to end, with the cluster faked and the probe going
// through the CLI's real API path to the fake AerolVM server.
func TestK8sVerifyCommand(t *testing.T) {
	h := newHarness(t)
	f := goodK8s()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	var realProbe func(context.Context, string, string, string) (string, error)
	k8sEnvFor = func(a *app, c *commonFlags, kubeContext string) k8sEnv {
		if kubeContext != "kind-x" {
			t.Errorf("kube context %q, want kind-x", kubeContext)
		}
		env := f.env()
		realProbe = orig(a, c, kubeContext).probe
		return env
	}

	if code := h.run("k8s", "verify", "--kube-context", "kind-x", "--json"); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	var out struct {
		OK     bool       `json:"ok"`
		Checks []k8sCheck `json:"checks"`
	}
	h.jsonOut(&out)
	if !out.OK || len(out.Checks) != 13 || strings.Contains(h.stderr.String(), "warning") {
		t.Fatalf("%+v %s", out, h.stderr.String())
	}

	// No AWS credentials here: the IMDS check is skipped with a warning
	// naming why, and the run still passes (the plan's error table).
	f.awsErr = errK8sNoAWSCredentials
	if code := h.run("k8s", "verify", "--kube-context", "kind-x"); code != exitOK {
		t.Fatalf("a skipped IMDS check exited %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "SKIP") ||
		!strings.Contains(h.stderr.String(), "aerolvm: warning: not checked: worker machines allow IMDSv2 only, with a hop limit of 1: no AWS credentials") {
		t.Fatalf("stdout %q stderr %q", h.stdout.String(), h.stderr.String())
	}
	f.awsErr = nil

	f.probeOut = map[string]string{"docker": "10.96.0.1:443"}
	if code := h.run("k8s", "verify", "--kube-context", "kind-x", "--probe-runtimes", "docker"); code != exitError {
		t.Fatalf("a reachable API exited %d, want 1", code)
	}
	if !strings.Contains(h.stdout.String(), "FAIL") || !strings.Contains(h.stderr.String(), "1 check(s) failed") {
		t.Fatalf("stdout %q stderr %q", h.stdout.String(), h.stderr.String())
	}

	// The real probe: create, run, destroy through the API.
	out2, err := realProbe(context.Background(), "alpine:3.20", "", "echo probed")
	if err != nil || !strings.Contains(out2, "probed") {
		t.Fatalf("probe = %q, %v", out2, err)
	}
	var listed []map[string]any
	if code := h.run("list", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	_ = json.Unmarshal([]byte(h.stdout.String()), &listed)
	if len(listed) != 0 {
		t.Fatalf("the probe sandbox was left behind: %v", listed)
	}

	for _, args := range [][]string{{"k8s"}, {"k8s", "status"}, {"k8s", "verify", "extra"}, {"k8s", "verify", "--nope"}} {
		if code := h.run(args...); code != exitUsage {
			t.Errorf("%v exited %d, want %d", args, code, exitUsage)
		}
	}
}

// The real hold, through the CLI's API path to the fake AerolVM server: a
// create named and tagged like any CLI create, in the zone asked for;
// deleted once by its release however often that runs, and a delete that
// fails is named with the command to finish it. After Ctrl-C nothing new
// is made, and a create already under way is let finish, then deleted,
// unless it outlasts k8sCleanupBound.
func TestK8sHold(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	probes := &k8sProbeSet{}
	hold := k8sHoldFor(h.app, &commonFlags{}, probes)
	observe := func(fn func(s *agenttoolstest.Server)) { h.fake.Observe(fn) }
	count := func() int { return h.fake.Count() }

	held, err := hold(ctx, "alpine:3.20", "gvisor", "us-east-1b")
	if err != nil {
		t.Fatal(err)
	}
	observe(func(s *agenttoolstest.Server) {
		req := s.LastCreate
		if req.Placement == nil || req.Placement.Zone != "us-east-1b" || req.Runtime != "gvisor" || req.Image != "alpine:3.20" ||
			req.Tags[agenttools.CreatedByTag] != "cli" || !strings.HasPrefix(req.Name, "agent-") {
			t.Errorf("create %+v", req)
		}
		// The server's backstop: an idle-destroy timer and nothing else.
		if l := req.Lifecycle; l == nil || *l != (models.Lifecycle{DestroyIfIdleFor: 30 * time.Minute}) {
			t.Errorf("lifecycle %+v, want destroy after 30 idle minutes", l)
		}
	})
	if out, err := held.run(ctx, "echo held"); err != nil || !strings.Contains(out, "held") {
		t.Fatalf("run = %q, %v", out, err)
	}
	held.release()
	held.release()
	observe(func(s *agenttoolstest.Server) {
		if s.DestroyCalls != 1 {
			t.Errorf("%d destroy calls, want 1", s.DestroyCalls)
		}
	})
	if count() != 0 || len(probes.left()) != 0 {
		t.Fatalf("the held sandbox was left behind (left: %v)", probes.left())
	}

	// No zone, no placement; a delete that fails is named, and stays in
	// the run's list of what may be left.
	if held, err = hold(ctx, "alpine:3.20", "", ""); err != nil {
		t.Fatal(err)
	}
	var id, name string
	observe(func(s *agenttoolstest.Server) {
		if s.LastCreate.Placement != nil {
			t.Errorf("placement %+v, want none", s.LastCreate.Placement)
		}
		id, name, s.FailDestroy = s.CreatedIDs[len(s.CreatedIDs)-1], s.LastCreate.Name, true
	})
	held.release()
	if !strings.Contains(h.stderr.String(), "aerolvm: warning: the probe sandbox "+name+" ("+id+") was not deleted: ") ||
		!strings.Contains(h.stderr.String(), "aerolvm destroy "+name) || !slices.Equal(probes.left(), []string{name}) {
		t.Fatalf("stderr %q, left %v", h.stderr.String(), probes.left())
	}
	observe(func(s *agenttoolstest.Server) { s.FailDestroy = false })
	h.fake.Remove(id)
	probes.drop(name)

	// After Ctrl-C, nothing new is made.
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	posts := 0
	observe(func(s *agenttoolstest.Server) { posts = s.CreatePosts })
	if _, err := hold(stopped, "alpine:3.20", "", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("hold after Ctrl-C = %v", err)
	}
	observe(func(s *agenttoolstest.Server) {
		if s.CreatePosts != posts {
			t.Error("a sandbox was made after Ctrl-C")
		}
	})

	// Ctrl-C while the create runs: it finishes, and is deleted at once.
	// The server goes on with the create after Ctrl-C (opened lets it
	// through then), as a real one may after the client gave up.
	interrupted := func(gate chan struct{}, opened bool) error {
		t.Helper()
		created := 0
		observe(func(s *agenttoolstest.Server) { s.CreateGate, posts, created = gate, s.CreatePosts, len(s.CreatedIDs) })
		hctx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := hold(hctx, "alpine:3.20", "", ""); done <- err }()
		wait := func(what string, met func(s *agenttoolstest.Server) bool) {
			t.Helper()
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
				ok := false
				observe(func(s *agenttoolstest.Server) { ok = met(s) })
				if ok {
					return
				}
				if time.Now().After(deadline) {
					t.Fatal(what)
				}
			}
		}
		wait("the create never reached the server", func(s *agenttoolstest.Server) bool { return s.CreatePosts > posts })
		cancel()
		if !opened {
			return <-done
		}
		go func() { time.Sleep(50 * time.Millisecond); close(gate) }()
		err := <-done
		wait("the server never made the sandbox", func(s *agenttoolstest.Server) bool { return len(s.CreatedIDs) > created })
		return err
	}
	if err := interrupted(make(chan struct{}), true); !errors.Is(err, context.Canceled) {
		t.Fatalf("hold interrupted mid-create = %v", err)
	}
	observe(func(s *agenttoolstest.Server) { s.CreateGate = nil })
	if count() != 0 {
		t.Fatal("a create interrupted by Ctrl-C was left behind")
	}

	// One that outlasts the bound is cut short.
	bound := k8sCleanupBound
	t.Cleanup(func() { k8sCleanupBound = bound })
	k8sCleanupBound = 20 * time.Millisecond
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	h.stderr.Reset()
	if err := interrupted(stuck, false); err == nil {
		t.Fatal("a create held past the bound returned no error")
	}
	// It was named before the create, so the warning names it. The server
	// had not made it when verify looked, but may still: it is kept as one
	// that may still appear, not one that is left.
	observe(func(s *agenttoolstest.Server) { name = s.LastCreate.Name })
	if want := "the probe sandbox " + name + " was not made before verify stopped, but its create may still finish; if it shows up, delete it with: aerolvm destroy " + name; !strings.Contains(h.stderr.String(), want) ||
		len(probes.left()) != 0 || !slices.Equal(probes.appearing(), []string{name}) {
		t.Fatalf("a create cut short: stderr %q, left %v, may appear %v", h.stderr.String(), probes.left(), probes.appearing())
	}
}

// k8sCreateProxy stands between the CLI and the fake server. Each create
// (POST /v1/sandboxes) reaches the fake only when forward is set, and the
// CLI gets status back (with code, if set) in place of the fake's answer,
// once gate opens if there is one: a gateway that gave up waiting (504),
// or a refusal. With hangup the connection breaks instead, with no answer.
// The first hide lookups by name after a create reach the fake, but the
// CLI is told no such sandbox exists, as when GetOrCreate's own lookup
// after a 409 misses. All else passes through. posted, when set, hears of
// each create as it comes.
type k8sCreateProxy struct {
	forward bool
	status  int
	code    string
	hangup  bool
	hide    int
	gate    chan struct{}
	posted  chan struct{}

	mu              sync.Mutex
	creates, hidden int
}

// hideLookup reports whether to tell the CLI that a lookup by name found
// nothing.
func (p *k8sCreateProxy) hideLookup(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.Path != "/v1/sandboxes" || r.URL.Query().Get("name") == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.creates == 0 || p.hidden >= p.hide {
		return false
	}
	p.hidden++
	return true
}

func (p *k8sCreateProxy) start(t *testing.T, fakeURL string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := http.NewRequestWithContext(r.Context(), r.Method, fakeURL+r.URL.RequestURI(), bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		req.Header = r.Header.Clone()
		create := r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes"
		if create && !p.forward {
			req = nil
		}
		var resp *http.Response
		if req != nil {
			if resp, err = http.DefaultClient.Do(req); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
		}
		if create {
			p.mu.Lock()
			p.creates++
			p.mu.Unlock()
			if p.posted != nil {
				select {
				case p.posted <- struct{}{}:
				default:
				}
			}
			if p.gate != nil {
				select {
				case <-p.gate:
				case <-r.Context().Done():
					return
				}
			}
			if p.hangup {
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = conn.Close()
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(p.status)
			_ = json.NewEncoder(w).Encode(models.ErrorResponse{Error: http.StatusText(p.status), Code: p.code})
			return
		}
		if p.hideLookup(r) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "[]")
			return
		}
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A create whose answer says nothing of the work (any 5xx, a 408, a broken
// connection, a 409 with no code) may come after the server made the
// sandbox: verify looks it up by name and deletes it, with no Ctrl-C
// needed. A 429 is looked up too but never warned about as still running,
// and any other 4xx, a 409 with a code included, is a refusal: not looked
// up, nor warned about, Ctrl-C or not (k8sCreateLeft).
func TestK8sHoldFailedCreate(t *testing.T) {
	for _, c := range []struct {
		name string
		// forward: the server makes the sandbox before the error answer.
		forward bool
		status  int
		// code: the error answer's machine code.
		code string
		// hangup: the connection breaks in place of the answer.
		hangup bool
		// hide: how many lookups by name after the create find nothing.
		hide int
		// interrupt: Ctrl-C while the create is under way.
		interrupt   bool
		wantLookups int
		wantStderr  string
		wantAppear  bool
	}{
		// The review's case: every create answered 504, the sandbox made.
		{name: "504 after the server made it", forward: true, status: http.StatusGatewayTimeout, wantLookups: 2},
		{name: "502 after the server made it", forward: true, status: http.StatusBadGateway, wantLookups: 2},
		// An ingress or Caddy can send a 503, and a forwarded create whose
		// peer reply was lost gets one though the peer made the sandbox.
		{name: "503 after the server made it", forward: true, status: http.StatusServiceUnavailable, wantLookups: 2},
		// A plain 500 says nothing of the work either.
		{name: "500 after the server made it", forward: true, status: http.StatusInternalServerError, wantLookups: 2},
		// The connection breaks once the create reached the server.
		{name: "a broken connection after the server made it", forward: true, hangup: true, wantLookups: 2},
		// A name clash: only an earlier try of this create can hold a
		// fresh name. GetOrCreate's own lookup after the 409 missed it
		// (hide), so verify looks again, finds it and deletes it.
		{name: "a 409 with no code after the server made it", forward: true, status: http.StatusConflict, hide: 1, wantLookups: 3},
		{name: "a 409 with no code after Ctrl-C, nothing made yet", status: http.StatusConflict, interrupt: true, wantLookups: 3,
			wantStderr: "was not made before verify stopped, but its create may still finish", wantAppear: true},
		// Made after verify looked: no warning with no Ctrl-C (the run
		// goes on; the idle timer deletes one that shows up later).
		{name: "504, nothing made yet", status: http.StatusGatewayTimeout, wantLookups: 2},
		{name: "504 after Ctrl-C, nothing made yet", status: http.StatusGatewayTimeout, interrupt: true, wantLookups: 2,
			wantStderr: "was not made before verify stopped, but its create may still finish", wantAppear: true},
		{name: "503 after Ctrl-C, nothing made yet", status: http.StatusServiceUnavailable, interrupt: true, wantLookups: 2,
			wantStderr: "was not made before verify stopped, but its create may still finish", wantAppear: true},
		// A proxy's request timeout: the request may be upstream still.
		{name: "408 after Ctrl-C, nothing made yet", status: http.StatusRequestTimeout, interrupt: true, wantLookups: 2,
			wantStderr: "was not made before verify stopped, but its create may still finish", wantAppear: true},
		// A 429 is answered before any work, but can be the last answer
		// after a try that made the sandbox (a team quota counts it):
		// looked up, never warned about as still running.
		{name: "a 429 after a try that made it", forward: true, status: http.StatusTooManyRequests, wantLookups: 2},
		{name: "a quota refusal after Ctrl-C", status: http.StatusTooManyRequests, interrupt: true, wantLookups: 2},
		{name: "a 403 refusal", status: http.StatusForbidden, wantLookups: 1},
		{name: "a 403 refusal after Ctrl-C", status: http.StatusForbidden, interrupt: true, wantLookups: 1},
		// A placement rule no node meets: a 409 with a code. Only
		// GetOrCreate's own two lookups, none by verify.
		{name: "a placement refusal (a 409 with a code)", status: http.StatusConflict, code: models.ErrorCodePlacementUnsatisfiable, wantLookups: 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			p := &k8sCreateProxy{forward: c.forward, status: c.status, code: c.code, hangup: c.hangup, hide: c.hide, posted: make(chan struct{}, 1)}
			if c.interrupt {
				p.gate = make(chan struct{})
			}
			h.env["SB_API_URL"] = p.start(t, h.fake.URL)
			probes := &k8sProbeSet{}
			hold := k8sHoldFor(h.app, &commonFlags{}, probes)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := hold(ctx, "alpine:3.20", "", ""); done <- err }()
			if c.interrupt {
				// The create is at the proxy (the SDK looked the name up
				// first): Ctrl-C, then the answer.
				select {
				case <-p.posted:
				case <-time.After(10 * time.Second):
					t.Fatal("the create never reached the server")
				}
				cancel()
				close(p.gate)
			}
			if err := <-done; err == nil {
				t.Fatal("hold returned no error")
			}
			lookups := 0
			h.fake.Observe(func(s *agenttoolstest.Server) {
				for _, q := range s.ListQueries {
					if strings.Contains(q, "name=agent-") {
						lookups++
					}
				}
			})
			if h.fake.Count() != 0 || len(probes.left()) != 0 || lookups != c.wantLookups ||
				(c.wantStderr == "") != (h.stderr.String() == "") || !strings.Contains(h.stderr.String(), c.wantStderr) ||
				(len(probes.appearing()) == 1) != c.wantAppear {
				t.Fatalf("count %d, left %v, may appear %v, %d lookup(s) (want %d), stderr %q",
					h.fake.Count(), probes.left(), probes.appearing(), lookups, c.wantLookups, h.stderr.String())
			}
		})
	}
}

// A probe sandbox whose create failed in a way that may have made it is
// deleted by its name when the server made it. A delete or a lookup that
// fails is named in a warning with the command to finish it, and stays in
// the list of what may be left. One the server has not made is dropped
// with no word while the run goes on; after Ctrl-C (stopped) it is kept as
// one that may still appear, and named, and the final note names it too.
func TestK8sDropByName(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tools, err := h.app.tools(ctx, &commonFlags{})
	if err != nil {
		t.Fatal(err)
	}
	probes := &k8sProbeSet{}
	for _, stopped := range []bool{false, true} {
		sb := h.fake.AddSandbox(models.Sandbox{Name: "agent-made0000000a", Image: "alpine:3.20"})
		probes.add(sb.Name)
		k8sDropByName(ctx, h.app, tools.Client(), probes, sb.Name, stopped)
		if h.fake.Count() != 0 || len(probes.left()) != 0 || len(probes.appearing()) != 0 || h.stderr.String() != "" {
			t.Fatalf("made (stopped %v): count %d, left %v, may appear %v, stderr %q", stopped, h.fake.Count(), probes.left(), probes.appearing(), h.stderr.String())
		}
	}

	// Not made, no Ctrl-C: dropped, no word.
	probes.add("agent-notmade00000")
	k8sDropByName(ctx, h.app, tools.Client(), probes, "agent-notmade00000", false)
	if len(probes.left()) != 0 || len(probes.appearing()) != 0 || h.stderr.String() != "" {
		t.Fatalf("not made, no Ctrl-C: left %v, may appear %v, stderr %q", probes.left(), probes.appearing(), h.stderr.String())
	}
	// Not made, after Ctrl-C: may still appear, and named.
	probes.add("agent-notmade00001")
	k8sDropByName(ctx, h.app, tools.Client(), probes, "agent-notmade00001", true)
	if !strings.Contains(h.stderr.String(), "the probe sandbox agent-notmade00001 was not made before verify stopped, but its create may still finish") ||
		len(probes.left()) != 0 || !slices.Equal(probes.appearing(), []string{"agent-notmade00001"}) {
		t.Fatalf("not made, after Ctrl-C: stderr %q, left %v, may appear %v", h.stderr.String(), probes.left(), probes.appearing())
	}
	if got, want := k8sLeftNote(probes), "these may still appear, as their create may finish after verify stopped: agent-notmade00001; delete each with: aerolvm destroy <name> (the server deletes each after 30 idle minutes anyway)"; got != want {
		t.Fatalf("left note %q, want %q", got, want)
	}

	h.stderr.Reset()
	sb := h.fake.AddSandbox(models.Sandbox{Name: "agent-made0000000b", Image: "alpine:3.20"})
	probes.add(sb.Name)
	h.fake.Observe(func(s *agenttoolstest.Server) { s.FailDestroy = true })
	k8sDropByName(ctx, h.app, tools.Client(), probes, sb.Name, true)
	if !strings.Contains(h.stderr.String(), "aerolvm: warning: the probe sandbox agent-made0000000b may be left (") ||
		!strings.Contains(h.stderr.String(), "delete it with: aerolvm destroy agent-made0000000b") || !slices.Equal(probes.left(), []string{"agent-made0000000b"}) {
		t.Fatalf("delete failed: stderr %q, left %v", h.stderr.String(), probes.left())
	}
	if got, want := k8sLeftNote(probes), "these probe sandboxes may be left: agent-made0000000b; these may still appear, as their create may finish after verify stopped: agent-notmade00001; delete each with: aerolvm destroy <name> (the server deletes each after 30 idle minutes anyway)"; got != want {
		t.Fatalf("left note %q, want %q", got, want)
	}
	if got := k8sLeftNote(nil); got != "no probe sandbox is left" {
		t.Fatalf("left note %q", got)
	}
}

// The left note's timer text is true for the names it lists: the sealed
// probe's sandbox goes at an age, any other after idle minutes, and a note
// that lists only one kind names only that kind's timer.
func TestK8sLeftNoteTimers(t *testing.T) {
	const plain, sealed = "agent-made0000000b", k8sSealedNamePrefix + "0a0b0c0d"
	for _, c := range []struct {
		name        string
		left, later []string
		want        string
	}{
		{"only plain probe sandboxes", []string{plain}, nil,
			"these probe sandboxes may be left: " + plain + "; delete each with: aerolvm destroy <name> (the server deletes each after 30 idle minutes anyway)"},
		{"only the sealed probe's sandbox", nil, []string{sealed},
			"these may still appear, as their create may finish after verify stopped: " + sealed +
				"; delete each with: aerolvm destroy <name> (the server deletes the sealed probe's sandbox within 20 minutes of its create anyway)"},
		{"both", []string{plain}, []string{sealed},
			"these probe sandboxes may be left: " + plain + "; these may still appear, as their create may finish after verify stopped: " + sealed +
				"; delete each with: aerolvm destroy <name> (the server deletes the sealed probe's sandbox within 20 minutes of its create, and any other probe sandbox after 30 idle minutes, anyway)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			probes := &k8sProbeSet{}
			for _, n := range c.left {
				probes.add(n)
			}
			for _, n := range c.later {
				probes.mayAppear(n)
			}
			if got := k8sLeftNote(probes); got != c.want {
				t.Fatalf("left note\n%q, want\n%q", got, c.want)
			}
		})
	}
}

// Every command verify prints for deleting a probe sandbox runs: each
// string in verify's source that names an aerolvm command for a sandbox
// (with %s or <name> where the sandbox goes) goes through the CLI's own
// parser with a real sandbox's name and its ID, and must delete it. A
// command the CLI does not take (`aerolvm delete <name>` exits 2, "unknown
// kind") fails here, wherever it is printed.
func TestK8sCleanupCommandsRun(t *testing.T) {
	files, err := filepath.Glob("k8s*.go")
	if err != nil {
		t.Fatal(err)
	}
	hint := regexp.MustCompile(`aerolvm ([a-z][a-z-]*(?: [a-z][a-z-]*)*) (?:%s|<name>)`)
	commands, sites := map[string][]string{}, 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			for _, m := range hint.FindAllStringSubmatch(s, -1) {
				commands[m[1]] = append(commands[m[1]], f)
				sites++
			}
			return true
		})
	}
	// The left note, the plain probes' three warnings and the sealed
	// probe's two notes: fewer means the scan no longer sees them.
	if sites < 6 {
		t.Fatalf("found %d cleanup commands (%v), want at least 6", sites, commands)
	}
	for command, where := range commands {
		for _, by := range []string{"name", "id"} {
			t.Run(command+" by "+by, func(t *testing.T) {
				h := newHarness(t)
				sb := h.fake.AddSandbox(models.Sandbox{Name: k8sSealedNamePrefix + "0a0b0c0d"})
				ref := sb.Name
				if by == "id" {
					ref = sb.ID
				}
				args := append(strings.Fields(command), ref)
				if code := h.run(args...); code != exitOK {
					t.Fatalf("aerolvm %s (printed in %v) exits %d: %s", strings.Join(args, " "), where, code, h.stderr.String())
				}
				if _, ok := h.fake.Sandbox(sb.ID); ok {
					t.Fatalf("aerolvm %s (printed in %v) left the sandbox", strings.Join(args, " "), where)
				}
			})
		}
	}
}

// k8sRealProbes is verify's environment with goodK8s's cluster and the
// real probe paths (the address probe's and the sealed probe's) to the
// fake AerolVM server. kubectl, when set, wraps the fake kubectl.
func k8sRealProbes(t *testing.T, kubectl func(ctx context.Context, next func(context.Context, ...string) ([]byte, error), args ...string) ([]byte, error)) {
	t.Helper()
	f := goodK8s()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(a *app, c *commonFlags, kubeContext string) k8sEnv {
		env := f.env()
		real := orig(a, c, kubeContext)
		env.probe, env.hold, env.probes, env.sealedProbe = real.probe, real.hold, real.probes, real.sealedProbe
		if kubectl != nil {
			next := env.kubectl
			env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) { return kubectl(ctx, next, args...) }
		}
		return env
	}
}

// k8sSealedPods is goodK8s's pods with the worker made a sealed
// confidential Nitro worker: verify's address probe of firecracker-nitro
// is skipped there before any create, so the sealed probe's sandbox is the
// run's only one.
var k8sSealedPods = strings.Replace(k8sGoodPods, `{"name":"SB_ROUTE_DNS_ADDR","value":"127.0.0.1:53053"}`,
	`{"name":"SB_ROUTE_DNS_ADDR","value":"127.0.0.1:53053"},{"name":"SB_ENABLE_FIRECRACKER","value":"true"},{"name":"SB_FIRECRACKER_BACKEND","value":"nitro"},`+
		`{"name":"SB_FIRECRACKER_NITRO_MODE","value":"confidential"},{"name":"SB_FIRECRACKER_NITRO_PROFILE","value":"sealed"}`, 1)

// k8sSealedVerify readies h for a verify run whose only probe sandbox is
// the sealed probe's: the fake serves sealed confidential sandboxes, and
// the kubectl wrapper it returns (for k8sRealProbes) reads k8sSealedPods.
// It returns verify's args too.
func k8sSealedVerify(h *harness) ([]string, func(context.Context, func(context.Context, ...string) ([]byte, error), ...string) ([]byte, error)) {
	h.fake.Observe(func(s *agenttoolstest.Server) {
		info := models.NewConfidentialInfo([]string{confidential.ProfileSealed})
		s.Confidential = &info
	})
	args := []string{"k8s", "verify", "--probe-runtimes", models.RuntimeFirecrackerNitro, "--sealed-probe", "--skip-signatures",
		"--sealed-probe-image", sealedImage, "--sealed-probe-control", "198.51.100.7:443"}
	return args, func(ctx context.Context, next func(context.Context, ...string) ([]byte, error), args ...string) ([]byte, error) {
		if len(args) > 3 && args[0] == "get" && args[1] == "pods" && args[3] == "aerolvm" {
			return []byte(k8sSealedPods), nil
		}
		return next(ctx, args...)
	}
}

// k8sSealedPortProxy stands in front of the fake API. The first read of
// the sealed probe's port through the toolbox proxy runs onPort (a test
// sends Ctrl-C there), and every such read answers 403 "port not exposed",
// as a server does while the port's push is on its way. A delete waits for
// hold to close, so Ctrl-C's "stopping" note counts the sandbox before its
// delete can end. Everything else goes to the fake.
func k8sSealedPortProxy(t *testing.T, fakeURL string, onPort func(), hold <-chan struct{}) string {
	t.Helper()
	u, err := url.Parse(fakeURL)
	if err != nil {
		t.Fatal(err)
	}
	fake := httputil.NewSingleHostReverseProxy(u)
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/toolbox/proxy/"):
			once.Do(onPort)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(models.ErrorResponse{Error: "port not exposed"})
			return
		case r.Method == http.MethodDelete:
			select {
			case <-hold:
			case <-time.After(10 * time.Second):
			}
		}
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// k8sSlowStopping writes to w, but holds the "stopping" note back for a
// while first, so a note that does not wait for it gets written before it.
// started, when set, hears when the "stopping" note begins: Ctrl-C has
// stopped the run by then.
type k8sSlowStopping struct {
	w       io.Writer
	started chan struct{}
}

func (s k8sSlowStopping) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("aerolvm: stopping")) {
		if s.started != nil {
			select {
			case s.started <- struct{}{}:
			default:
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return s.w.Write(p)
}

// Ctrl-C during the run: the probe in flight is stopped, its sandbox is
// deleted, no other sandbox is made, and the run exits 128+SIGINT with a
// note instead of a table of half-run checks. The "stopping" note comes
// first, with how many probe sandboxes it deletes (none: no count), and the
// final note names any that may be left. The "stopping" note is written
// slowly (k8sSlowStopping), and still comes before every other note: the
// final note and each probe sandbox warning (a failed delete, a create that
// failed after Ctrl-C) wait for it. The sealed probe's sandbox follows the
// same rules: counted, deleted, named when left, and its warnings after the
// "stopping" note.
func TestK8sVerifyInterrupted(t *testing.T) {
	const left = "; delete each with: aerolvm destroy <name> (the server deletes each after 30 idle minutes anyway)"
	const sealedLeft = "; delete each with: aerolvm destroy <name> (the server deletes the sealed probe's sandbox within 20 minutes of its create anyway)"
	for _, c := range []struct {
		name string
		// sealed: verify runs the sealed probe on a sealed worker, and its
		// sandbox is the only one; Ctrl-C comes while verify waits for its
		// port, or (failCreate) while its create is under way. Its notes
		// from before Ctrl-C come before the "stopping" note.
		sealed bool
		// failDestroy: the probe sandbox's delete fails.
		failDestroy bool
		// beforeProbes: Ctrl-C comes during the first kubectl read, before
		// any probe sandbox is asked for.
		beforeProbes bool
		// failCreate: Ctrl-C comes while the create is under way, and the
		// create then fails (500): with nothing made, or (made) after the
		// server made the sandbox.
		failCreate, made bool
		wantStopping     string
		// wantWarning, wantFinal: with NAME for the probe sandbox's.
		wantWarning string
		wantFinal   string
		// wantCreates: creates the server saw; each made one runs a probe
		// command, unless its create failed.
		wantCreates int
		// lateNote: the "stopping" note's goroutine starts late, after the
		// probe that Ctrl-C stopped could have left the set (#2478).
		lateNote bool
	}{
		{name: "the probe sandbox is deleted", wantCreates: 1,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es); press Ctrl-C again to stop at once and leave them",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; no probe sandbox is left"},
		{name: "its delete fails", failDestroy: true, wantCreates: 1,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es)",
			wantWarning:  "aerolvm: warning: the probe sandbox NAME (",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; these probe sandboxes may be left: NAME" + left},
		{name: "before any probe sandbox", beforeProbes: true,
			wantStopping: "aerolvm: stopping (interrupt)\n",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; no probe sandbox is left"},
		{name: "its create fails after Ctrl-C", failCreate: true,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es)",
			wantWarning:  "aerolvm: warning: the probe sandbox NAME was not made before verify stopped, but its create may still finish",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; these may still appear, as their create may finish after verify stopped: NAME" + left},
		{name: "its create fails after Ctrl-C, and the delete of what it made fails", failCreate: true, made: true, failDestroy: true, wantCreates: 1,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es)",
			wantWarning:  "aerolvm: warning: the probe sandbox NAME may be left (",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; these probe sandboxes may be left: NAME" + left},
		{name: "the sealed probe's sandbox is deleted", sealed: true, wantCreates: 1,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es); press Ctrl-C again to stop at once and leave them",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; no probe sandbox is left"},
		{name: "the sealed probe's delete fails", sealed: true, failDestroy: true, wantCreates: 1,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es)",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; these probe sandboxes may be left: NAME" + sealedLeft},
		{name: "the sealed probe's create fails after Ctrl-C", sealed: true, failCreate: true,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es)",
			wantWarning:  "aerolvm: warning: the probe sandbox NAME was not made before verify stopped, but its create may still finish",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; these may still appear, as their create may finish after verify stopped: NAME" + sealedLeft},
		{name: "the probe sandbox is deleted, and the note starts late", wantCreates: 1, lateNote: true,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es); press Ctrl-C again to stop at once and leave them",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; no probe sandbox is left"},
		{name: "the sealed probe's create fails after Ctrl-C, and the note starts late", sealed: true, failCreate: true, lateNote: true,
			wantStopping: "aerolvm: stopping (interrupt): deleting 1 probe sandbox(es)",
			wantWarning:  "aerolvm: warning: the probe sandbox NAME was not made before verify stopped, but its create may still finish",
			wantFinal:    "aerolvm: k8s verify stopped (interrupt) before it finished; these may still appear, as their create may finish after verify stopped: NAME" + sealedLeft},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			started := make(chan struct{}, 1)
			h.app.stderr = k8sSlowStopping{w: h.stderr, started: started}
			if c.lateNote {
				// The note's goroutine waits, before it counts, until the
				// probe set changes after it began, or 300 ms. If drop or
				// mayAppear did not wait for the note, the probe that
				// Ctrl-C stopped would leave the set first and the note
				// would count none.
				var mu sync.Mutex
				var changed chan struct{}
				k8sProbeSetChanged = func() {
					mu.Lock()
					defer mu.Unlock()
					if changed != nil {
						close(changed)
						changed = nil
					}
				}
				k8sStoppingNoteHook = func() {
					ch := make(chan struct{})
					mu.Lock()
					changed = ch
					mu.Unlock()
					select {
					case <-ch:
					case <-time.After(300 * time.Millisecond):
					}
				}
				t.Cleanup(func() { k8sProbeSetChanged, k8sStoppingNoteHook = nil, nil })
			}
			args := []string{"k8s", "verify"}
			var kubectl func(context.Context, func(context.Context, ...string) ([]byte, error), ...string) ([]byte, error)
			if c.sealed {
				args, kubectl = k8sSealedVerify(h)
				if !c.failCreate {
					// Ctrl-C at the first read of the probe's port; the
					// delete waits until the "stopping" note has begun.
					stopped := make(chan struct{})
					go func() {
						defer close(stopped)
						select {
						case <-started:
						case <-time.After(10 * time.Second):
						}
					}()
					h.env["SB_API_URL"] = k8sSealedPortProxy(t, h.fake.URL, func() { h.interrupt <- os.Interrupt }, stopped)
				}
			}
			if c.failCreate {
				// The create waits at the proxy. Ctrl-C, then, once the
				// "stopping" note has begun (so the run is stopped), the
				// create's 500: the warning comes while that note is still
				// being written.
				p := &k8sCreateProxy{forward: c.made, status: http.StatusInternalServerError, gate: make(chan struct{}), posted: make(chan struct{}, 1)}
				h.env["SB_API_URL"] = p.start(t, h.fake.URL)
				go func() {
					defer close(p.gate)
					select {
					case <-p.posted:
					case <-time.After(10 * time.Second):
						return
					}
					h.interrupt <- os.Interrupt
					select {
					case <-started:
					case <-time.After(10 * time.Second):
					}
				}()
			}
			if c.beforeProbes {
				var once sync.Once
				kubectl = func(ctx context.Context, next func(context.Context, ...string) ([]byte, error), args ...string) ([]byte, error) {
					once.Do(func() {
						h.interrupt <- os.Interrupt
						<-ctx.Done()
					})
					return next(ctx, args...)
				}
			}
			k8sRealProbes(t, kubectl)
			h.fake.Observe(func(s *agenttoolstest.Server) {
				s.FailDestroy = c.failDestroy
				s.ExecFunc = func(_ string, _ io.Reader, _ func(byte, []byte), killed <-chan struct{}) (int, string) {
					select {
					case h.interrupt <- os.Interrupt:
					default:
					}
					select {
					case <-killed:
						return 137, "KILL"
					case <-time.After(5 * time.Second):
						// Nothing stopped it: the run goes on as if Ctrl-C did nothing.
						return 0, ""
					}
				}
			})
			code := h.run(args...)
			var name string
			creates, execs := 0, 0
			h.fake.Observe(func(s *agenttoolstest.Server) {
				name, creates, execs = s.LastCreate.Name, s.CreatePosts, len(s.ExecCommands)
				if c.failCreate {
					// The server never saw the create: the name is the
					// one GetOrCreate (or, for the sealed probe, the
					// lookup after the create) looked up.
					for _, q := range s.ListQueries {
						if v, _ := url.ParseQuery(q); v.Get("name") != "" {
							name = v.Get("name")
						}
					}
				}
			})
			stderr := h.stderr.String()
			final := strings.ReplaceAll(c.wantFinal, "NAME", name)
			stopping, ended := strings.Index(stderr, c.wantStopping), strings.Index(stderr, final)
			// Only the sealed probe's own notes from before Ctrl-C may come
			// before the "stopping" note.
			before := true
			for _, line := range strings.Split(stderr[:max(stopping, 0)], "\n") {
				before = before && (line == "" || c.sealed && strings.HasPrefix(line, "aerolvm: sealed probe: "))
			}
			if code != signalExit(os.Interrupt) || strings.Contains(h.stdout.String(), "RESULT") || stopping < 0 || !before || ended < stopping ||
				(c.beforeProbes && strings.Contains(stderr, "deleting")) || (name == "" && !c.beforeProbes) ||
				(c.sealed && !strings.HasPrefix(name, k8sSealedNamePrefix)) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q\nwant %q, then %q", code, h.stdout.String(), stderr, c.wantStopping, final)
			}
			if c.wantWarning != "" {
				warning := strings.ReplaceAll(c.wantWarning, "NAME", name)
				if w := strings.Index(stderr, warning); w <= stopping || w > ended {
					t.Fatalf("stderr %q\nwant %q, then %q, then %q", stderr, c.wantStopping, warning, final)
				}
			}
			wantExecs := c.wantCreates
			if c.failCreate || c.sealed {
				// A sealed sandbox runs no command from the host.
				wantExecs = 0
			}
			if creates != c.wantCreates || execs != wantExecs {
				t.Errorf("%d create(s) and %d exec(s), want %d and %d", creates, execs, c.wantCreates, wantExecs)
			}
			if want := map[bool]int{false: 0, true: 1}[c.failDestroy]; h.fake.Count() != want {
				t.Fatalf("%d sandbox(es) left on the server, want %d", h.fake.Count(), want)
			}
		})
	}
}

// A second Ctrl-C stops verify at once (k8sExit), naming each probe
// sandbox that may be left and the command to delete it: one held while
// verify deletes it, one whose create is still under way (named before
// it, so it is listed), and the sealed probe's while its delete is under
// way.
func TestK8sVerifyInterruptedTwice(t *testing.T) {
	const left = "; delete each with: aerolvm destroy <name> (the server deletes each after 30 idle minutes anyway)"
	for _, c := range []struct {
		name string
		// duringCreate: both Ctrl-Cs come while the server holds the
		// create (CreateGate); else while the probe sandbox runs.
		duringCreate bool
		// sealed: verify runs the sealed probe on a sealed worker, and
		// both Ctrl-Cs come at the first read of its port; its delete
		// waits for the exit.
		sealed   bool
		wantLeft string
	}{
		{name: "while the probe sandbox is held", wantLeft: left},
		{name: "while its create is under way", duringCreate: true, wantLeft: left},
		{name: "while the sealed probe's sandbox is deleted", sealed: true,
			wantLeft: "; delete each with: aerolvm destroy <name> (the server deletes the sealed probe's sandbox within 20 minutes of its create anyway)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			exit := k8sExit
			t.Cleanup(func() { k8sExit = exit })
			exited := make(chan int, 1)
			k8sExit = func(code int) { exited <- code }
			// twice sends both signals, then waits for the exit.
			twice := func(between func()) {
				h.interrupt <- os.Interrupt
				between()
				h.interrupt <- os.Interrupt
				select {
				case code := <-exited:
					exited <- code
				case <-time.After(10 * time.Second):
				}
			}
			args := []string{"k8s", "verify"}
			var kubectl func(context.Context, func(context.Context, ...string) ([]byte, error), ...string) ([]byte, error)
			switch {
			case c.sealed:
				args, kubectl = k8sSealedVerify(h)
				deleted := make(chan struct{})
				h.env["SB_API_URL"] = k8sSealedPortProxy(t, h.fake.URL, func() {
					defer close(deleted)
					twice(func() {})
				}, deleted)
			case c.duringCreate:
				gate := make(chan struct{})
				h.fake.Observe(func(s *agenttoolstest.Server) { s.CreateGate = gate })
				go func() {
					defer close(gate)
					for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
						posts := 0
						h.fake.Observe(func(s *agenttoolstest.Server) { posts = s.CreatePosts })
						if posts > 0 {
							twice(func() {})
							return
						}
					}
				}()
			default:
				h.fake.Observe(func(s *agenttoolstest.Server) {
					s.ExecFunc = func(_ string, _ io.Reader, _ func(byte, []byte), killed <-chan struct{}) (int, string) {
						// The second while the probe sandbox is still held.
						twice(func() { <-killed })
						return 137, "KILL"
					}
				})
			}
			k8sRealProbes(t, kubectl)
			h.run(args...)
			var code int
			select {
			case code = <-exited:
			case <-time.After(10 * time.Second):
				t.Fatalf("a second Ctrl-C did not stop verify at once\n%s", h.stderr.String())
			}
			var name string
			h.fake.Observe(func(s *agenttoolstest.Server) { name = s.LastCreate.Name })
			if want := "aerolvm: k8s verify stopped at once (interrupt); these probe sandboxes may be left: " + name + c.wantLeft; code != signalExit(os.Interrupt) || name == "" ||
				c.sealed != strings.HasPrefix(name, k8sSealedNamePrefix) || !strings.Contains(h.stderr.String(), want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, h.stderr.String(), want)
			}
		})
	}
}

// With no Ctrl-C, a probe sandbox warning waits for nothing: each failed
// delete is named, and verify runs on to its table. A warning that waited
// for a "stopping" note no signal will ever print would hang verify for
// good; the test gives up after 20 s, so a hang fails it, not CI.
func TestK8sVerifyWarnsWithoutCtrlC(t *testing.T) {
	h := newHarness(t)
	k8sRealProbes(t, nil)
	h.fake.Observe(func(s *agenttoolstest.Server) { s.FailDestroy = true })
	done := make(chan int, 1)
	go func() { done <- h.run("k8s", "verify") }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("verify hung on a warning with no Ctrl-C\nstderr %q", h.stderr.String())
	}
	stderr := h.stderr.String()
	if !strings.Contains(stderr, "was not deleted") || strings.Contains(stderr, "aerolvm: stopping") ||
		!strings.Contains(h.stdout.String(), "RESULT") {
		t.Fatalf("stdout %q\nstderr %q", h.stdout.String(), stderr)
	}
}

// The real kubectl and cosign calls, with stand-in scripts on PATH.
func TestK8sRealCommands(t *testing.T) {
	if runtimeGOOS() == "windows" {
		t.Skip("shell stand-ins")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("kubectl", `case "$*" in *fail*) echo "error: forbidden" >&2; exit 1;; esac; echo "args: $*"`)
	write("cosign", `case "$2" in *unsigned*) echo "Error: no signatures found" >&2; exit 1;; esac; exit 0`)
	t.Setenv("PATH", dir)
	env := k8sEnvFor(&app{}, &commonFlags{}, "kind-x")

	out, err := env.kubectl(context.Background(), "get", "pods")
	if err != nil || strings.TrimSpace(string(out)) != "args: --context kind-x get pods" {
		t.Fatalf("kubectl = %q, %v", out, err)
	}
	if _, err := env.kubectl(context.Background(), "get", "fail"); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("a failing kubectl: %v", err)
	}
	if out, err := k8sEnvFor(&app{}, &commonFlags{}, "").kubectl(context.Background(), "version"); err != nil || strings.TrimSpace(string(out)) != "args: version" {
		t.Fatalf("no context: %q, %v", out, err)
	}
	if err := env.cosign(context.Background(), "ghcr.io/aerol-ai/aerolvm:v1"); err != nil {
		t.Fatalf("a signed image: %v", err)
	}
	if err := env.cosign(context.Background(), "ghcr.io/x/unsigned:v1"); err == nil || !strings.Contains(err.Error(), "no signatures found") {
		t.Fatalf("an unsigned image: %v", err)
	}
}

// A pod not yet given an address is probed on the bridge gateway only, and
// a probe without an AerolVM login fails with the reason.
func TestK8sProbeEdges(t *testing.T) {
	f := &fakeK8s{pods: strings.Replace(k8sGoodPods, `"podIP":"10.244.0.12"`, `"podIP":""`, 1)}
	k8sVerify(context.Background(), f.env(), k8sOpts)
	if strings.Contains(f.commands[0], ":21212 :") || strings.Contains(f.commands[0], " :2220") {
		t.Fatalf("an empty address was probed: %s", f.commands[0])
	}
	if !strings.Contains(f.commands[0], "10.200.0.1:21212") {
		t.Fatalf("the bridge gateway was not probed: %s", f.commands[0])
	}
	// The API server's own addresses unreadable or not JSON: the probe
	// still tries its Service address.
	for _, endpoints := range []string{"", "nope"} {
		f := goodK8s()
		f.apiEndpoints = endpoints
		k8sVerify(context.Background(), f.env(), k8sOpts)
		if strings.Contains(f.commands[0], ":6443") || !strings.Contains(f.commands[0], "10.96.0.1:443") {
			t.Fatalf("endpoints %q: %s", endpoints, f.commands[0])
		}
	}

	h := newHarness(t)
	delete(h.env, "SB_API_URL")
	delete(h.env, "SB_PAT_TOKEN")
	t.Setenv("HOME", t.TempDir())
	if _, err := k8sEnvFor(h.app, &commonFlags{}, "").probe(context.Background(), "alpine:3.20", "", "true"); err == nil {
		t.Fatal("a probe ran without an AerolVM login")
	}
}

// TestK8sPolicySelection: a policy selects the worker pod the way
// Kubernetes does (labels and expressions), and with no policyTypes it
// limits egress only when it has egress rules.
func TestK8sPolicySelection(t *testing.T) {
	worker := map[string]string{"app": "aerolvm", "tier": "worker"}
	sel := func(raw string) k8sLabelSelector {
		var s k8sLabelSelector
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	for raw, want := range map[string]bool{
		`{}`:                                true,
		`{"matchLabels":{"app":"aerolvm"}}`: true,
		`{"matchLabels":{"app":"other"}}`:   false,
		`{"matchLabels":{"zone":""}}`:       false, // a missing label is not an empty one
		`{"matchExpressions":[{"key":"tier","operator":"In","values":["worker","gateway"]}]}`: true,
		`{"matchExpressions":[{"key":"tier","operator":"In","values":["gateway"]}]}`:          false,
		`{"matchExpressions":[{"key":"tier","operator":"NotIn","values":["gateway"]}]}`:       true,
		`{"matchExpressions":[{"key":"tier","operator":"NotIn","values":["worker"]}]}`:        false,
		`{"matchExpressions":[{"key":"app","operator":"Exists"}]}`:                            true,
		`{"matchExpressions":[{"key":"zone","operator":"Exists"}]}`:                           false,
		`{"matchExpressions":[{"key":"zone","operator":"DoesNotExist"}]}`:                     true,
		`{"matchExpressions":[{"key":"app","operator":"DoesNotExist"}]}`:                      false,
		`{"matchExpressions":[{"key":"app","operator":"Gt","values":["1"]}]}`:                 false,
	} {
		if got := sel(raw).matches(worker); got != want {
			t.Errorf("%s matches = %v, want %v", raw, got, want)
		}
	}
	var np k8sNetworkPolicy
	if np.limitsEgress() {
		t.Fatal("no types and no egress rules limits nothing")
	}
	if err := json.Unmarshal([]byte(`{"spec":{"egress":[{"to":[{"ipBlock":{"cidr":"10.50.0.0/16"}}]}]}}`), &np); err != nil || !np.limitsEgress() || np.opens() != "" {
		t.Fatalf("egress rules with no types limit egress: %v %q", err, np.opens())
	}
}

// An older cosign finds no signature on a signed release image: the failure
// says which cosign to use.
func TestCosignFailure(t *testing.T) {
	err := cosignFailure(errors.New("exit status 1"), []byte("Error: no signatures found\nmain.go:69: error during command execution: no signatures found\n"))
	if !strings.Contains(err.Error(), "cosign v3 or later") {
		t.Fatalf("err = %v, want the cosign v3 hint", err)
	}
	err = cosignFailure(errors.New("exit status 1"), []byte("Error: none of the expected identities matched\n"))
	if strings.Contains(err.Error(), "cosign v3") || !strings.Contains(err.Error(), "none of the expected identities matched") {
		t.Fatalf("err = %v, want the last line only", err)
	}
}

// A runtime the install's create policy refuses (the bank preset: gVisor
// only) is skipped, not failed: its walls are moot. If every runtime is
// refused, nothing was probed, and that fails.
func TestK8sProbeSkipsRuntimesThePolicyRefuses(t *testing.T) {
	refused := errors.New(`api 403: create refused by policy rule "runtimes": runtime "docker" is not allowed on this server`)
	f := goodK8s()
	f.probeErrs = map[string]error{"docker": refused}
	got := k8sResults(k8sVerify(context.Background(), f.env(), k8sOpts))
	if !strings.HasPrefix(got["a docker sandbox cannot reach the worker, another pod or the Kubernetes API"], "skip: the create policy allows no docker sandbox") ||
		!strings.HasPrefix(got["a gvisor sandbox cannot reach the worker, another pod or the Kubernetes API"], "pass:") {
		t.Fatalf("results = %v", got)
	}
	f = goodK8s()
	f.probeErrs = map[string]error{"docker": refused, "gvisor": refused}
	got = k8sResults(k8sVerify(context.Background(), f.env(), k8sOpts))
	if !strings.HasPrefix(got["a docker or gvisor sandbox cannot reach the worker, another pod or the Kubernetes API"], "fail: no runtime could be probed") {
		t.Fatalf("results = %v", got)
	}
	// Any other refusal is still a failure.
	f = goodK8s()
	f.probeErrs = map[string]error{"docker": errors.New("cluster: no worker placement target available")}
	if got := k8sResults(k8sVerify(context.Background(), f.env(), k8sOpts)); !strings.HasPrefix(got["a docker sandbox cannot reach the worker, another pod or the Kubernetes API"], "fail: probe:") {
		t.Fatalf("results = %v", got)
	}
}

// A runtime whose pool runs only sealed confidential sandboxes is skipped
// with the reason, and the other runtimes are still probed. A sealed skip
// is no probe: if every runtime was skipped, for that reason or the create
// policy, the rule fails.
func TestK8sProbeSkipsSealedPools(t *testing.T) {
	const (
		nitro  = "a firecracker-nitro sandbox cannot reach the worker, another pod or the Kubernetes API"
		gvisor = "a gvisor sandbox cannot reach the worker, another pod or the Kubernetes API"
	)
	o := k8sOpts
	o.probeRuntimes = []string{"gvisor", "firecracker-nitro"}
	f := goodK8s()
	f.probeErrs = map[string]error{"firecracker-nitro": errK8sProbeSealed}
	got := k8sResults(k8sVerify(context.Background(), f.env(), o))
	if got[nitro] != "skip: "+errK8sProbeSealed.Error() || !strings.HasPrefix(got[gvisor], "pass:") {
		t.Fatalf("results = %v", got)
	}
	if len(f.commands) != 2 || !strings.HasPrefix(f.commands[0], "gvisor ") {
		t.Fatalf("the gvisor probe did not run: %v", f.commands)
	}

	// Only the sentinel skips: an error that merely says "sealed", such as
	// a sealed agent's own 403, fails.
	f = goodK8s()
	f.probeErrs = map[string]error{"firecracker-nitro": errors.New("api 403: refused: this confidential sandbox's profile is sealed; the host cannot run commands in it or read its files")}
	if got := k8sResults(k8sVerify(context.Background(), f.env(), o)); !strings.HasPrefix(got[nitro], "fail: probe: api 403: refused") {
		t.Fatalf("an error that says sealed: %q", got[nitro])
	}

	for name, tc := range map[string]struct {
		runtimes []string
		errs     map[string]error
		rule     string
	}{
		"only a sealed runtime": {[]string{"firecracker-nitro"}, map[string]error{"firecracker-nitro": errK8sProbeSealed}, nitro},
		"one refused by the policy, one sealed": {[]string{"gvisor", "firecracker-nitro"},
			map[string]error{"gvisor": errors.New(`create refused by policy rule "runtimes"`), "firecracker-nitro": errK8sProbeSealed},
			"a gvisor or firecracker-nitro sandbox cannot reach the worker, another pod or the Kubernetes API"},
	} {
		t.Run(name, func(t *testing.T) {
			o := k8sOpts
			o.probeRuntimes = tc.runtimes
			f := goodK8s()
			f.probeErrs = tc.errs
			checks := k8sVerify(context.Background(), f.env(), o)
			last := checks[len(checks)-1]
			if last.Name != tc.rule || last.Result != k8sFail || last.Detail != k8sNothingProbed {
				t.Fatalf("last check = %+v, want a fail of %q", last, tc.rule)
			}
			if skip := checks[len(checks)-2]; skip.Result != k8sSkip || !strings.Contains(skip.Detail, "sealed confidential") {
				t.Fatalf("the sealed runtime's check = %+v, want its skip", skip)
			}
		})
	}
}

// k8sConfidentialFront puts a confidential node in front of the harness's
// fake AerolVM server. There every firecracker-nitro create is
// confidential, with the confidential field or without it (sandboxd's
// RefuseConfidentialCreate and sandboxConfidential). With kms the node
// keeps disk keys with the customer's KMS key, so it refuses a create with
// no AWS role (409 confidential_refused, by the node's own rule). Without,
// it makes the sandbox, and the row names profile. Every other request
// goes to the fake as it is.
func k8sConfidentialFront(t *testing.T, h *harness, kms bool, profile string) {
	t.Helper()
	inner := h.fake.Config.Handler
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sandboxes" {
			inner.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		var req models.CreateSandboxRequest
		if err == nil {
			err = json.Unmarshal(body, &req)
		}
		if err != nil {
			t.Errorf("the create's body: %v", err)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if req.Runtime != models.RuntimeFirecrackerNitro {
			inner.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := models.RefuseConfidentialCreate(&req, kms); err != nil {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(models.ErrorResponse{Code: models.ErrorCodeConfidentialRefused, Error: err.Error()})
			return
		}
		rec := httptest.NewRecorder()
		inner.ServeHTTP(rec, r)
		var resp models.CreateSandboxResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Errorf("the fake's create: %v", err)
		}
		resp.Confidential = &models.SandboxConfidential{Profile: profile}
		w.WriteHeader(rec.Code)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(front.Close)
	h.env["SB_API_URL"] = front.URL
}

// The command end to end on a confidential Nitro pool, as in the live EKS
// run m2e-1208a: its nodes have KMS and run only the sealed profile, so
// the firecracker-nitro probe's create is refused (it has no AWS role),
// and a role would not help (a sealed sandbox takes no command). verify
// skips that runtime with the reason, still probes gVisor, and passes.
// Anything less sure is still a failure.
func TestK8sVerifySealedConfidentialPool(t *testing.T) {
	const (
		nitro  = "a firecracker-nitro sandbox cannot reach the worker, another pod or the Kubernetes API"
		gvisor = "a gvisor sandbox cannot reach the worker, another pod or the Kubernetes API"
	)
	h := newHarness(t)
	f := goodK8s()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(a *app, c *commonFlags, kubeContext string) k8sEnv {
		env := f.env()
		env.probe = orig(a, c, kubeContext).probe
		return env
	}
	sealed := models.NewConfidentialInfo([]string{confidential.ProfileSealed})
	setInfo := func(info *models.ConfidentialInfo) {
		h.fake.Observe(func(s *agenttoolstest.Server) { s.Confidential = info })
	}
	setInfo(&sealed)
	h.fake.Observe(func(s *agenttoolstest.Server) {
		// The probe's command reaches nothing.
		s.ExecFunc = func(string, io.Reader, func(byte, []byte), <-chan struct{}) (int, string) { return 0, "" }
	})
	verify := func(runtimes string) (int, []k8sCheck) {
		t.Helper()
		code := h.run("k8s", "verify", "--probe-runtimes", runtimes, "--json")
		var out struct {
			OK     bool       `json:"ok"`
			Checks []k8sCheck `json:"checks"`
		}
		h.jsonOut(&out)
		if out.OK != (code == exitOK) {
			t.Fatalf("ok %v with exit %d", out.OK, code)
		}
		return code, out.Checks
	}
	execs := func() int {
		n := 0
		h.fake.Observe(func(s *agenttoolstest.Server) { n = len(s.ExecCommands) })
		return n
	}
	left := func() {
		t.Helper()
		var list struct {
			Sandboxes []json.RawMessage `json:"sandboxes"`
		}
		if code := h.run("list", "--json"); code != exitOK {
			t.Fatal(h.stderr.String())
		}
		h.jsonOut(&list)
		if len(list.Sandboxes) != 0 {
			t.Fatalf("a probe sandbox was left behind: %s", h.stdout.String())
		}
	}
	skipped := "skip: " + errK8sProbeSealed.Error()

	k8sConfidentialFront(t, h, true, "")
	code, checks := verify("gvisor,firecracker-nitro")
	got := k8sResults(checks)
	if code != exitOK || !strings.HasPrefix(got[nitro], skipped) || !strings.Contains(got[nitro], "confidential_refused") || !strings.HasPrefix(got[gvisor], "pass:") {
		t.Fatalf("exit %d, results %v", code, got)
	}
	if !strings.Contains(h.stderr.String(), "aerolvm: warning: not checked: "+nitro+": "+errK8sProbeSealed.Error()) {
		t.Fatalf("no warning for the skip: %s", h.stderr.String())
	}
	left()

	// The workers' settings show a plain Nitro pool beside a sealed one
	// (mid-change), and the real create lands on the sealed node: no skip,
	// since the plain pool's walls went untested.
	mixed := []k8sPod{
		k8sWorkerPod("c-0", "conf", "SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro", "SB_FIRECRACKER_NITRO_MODE", "confidential", "SB_CONFIDENTIAL_KMS_KEY_ARN", "arn:aws:kms:us-east-1:000000000000:key/test"),
		k8sWorkerPod("n-0", "nitro", "SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro"),
	}
	realEnv := f.env()
	realEnv.probe = orig(h.app, &commonFlags{}, "").probe
	nitroOnly := k8sOpts
	nitroOnly.probeRuntimes = []string{"firecracker-nitro"}
	if got := k8sResults(k8sProbe(context.Background(), realEnv, mixed, nitroOnly))[nitro]; !strings.HasPrefix(got, "fail: "+skipped[len("skip: "):]) ||
		!strings.Contains(got, "(the server refused the create: confidential_refused); but worker pool nitro runs firecracker-nitro sandboxes a probe can run in") {
		t.Fatalf("a plain pool beside the sealed one: %q", got)
	}
	left()

	// Only the sealed runtime: nothing was probed, and that fails.
	code, checks = verify("firecracker-nitro")
	if last := checks[len(checks)-1]; code != exitError || last.Name != nitro || last.Result != k8sFail || last.Detail != k8sNothingProbed {
		t.Fatalf("exit %d, last check %+v", code, last)
	}

	// Some confidential node runs the open profile, or the profiles cannot
	// be read: a probe may be possible there, so the refusal fails.
	open := models.NewConfidentialInfo([]string{confidential.ProfileOpen, confidential.ProfileSealed})
	for _, info := range []*models.ConfidentialInfo{&open, nil} {
		setInfo(info)
		code, checks = verify("gvisor,firecracker-nitro")
		if got := k8sResults(checks)[nitro]; code != exitError || !strings.HasPrefix(got, "fail: probe: "+models.ErrConfidentialRefused.Error()) ||
			!strings.Contains(got, models.ConfidentialNeedsAWSRole) {
			t.Fatalf("profiles %v: exit %d, %q", info, code, got)
		}
	}
	setInfo(&sealed)

	// A node without KMS, set to the sealed profile, makes the sandbox:
	// its row says sealed, so no command is sent to it, and it is deleted.
	k8sConfidentialFront(t, h, false, confidential.ProfileSealed)
	before := execs()
	code, checks = verify("firecracker-nitro,gvisor")
	if got := k8sResults(checks); code != exitOK || got[nitro] != skipped || !strings.HasPrefix(got[gvisor], "pass:") || execs() != before+1 {
		t.Fatalf("exit %d, results %v, %d exec(s)", code, got, execs()-before)
	}
	left()

	// An open confidential sandbox takes commands: it is probed.
	k8sConfidentialFront(t, h, false, confidential.ProfileOpen)
	if code, checks = verify("firecracker-nitro"); code != exitOK || !strings.HasPrefix(k8sResults(checks)[nitro], "pass:") {
		t.Fatalf("exit %d, results %v", code, k8sResults(checks))
	}

	// Any other refusal of the create still fails.
	h.fake.Observe(func(s *agenttoolstest.Server) { s.ConflictAlways = true })
	if code, checks = verify("gvisor"); code != exitError || !strings.HasPrefix(k8sResults(checks)[gvisor], "fail: probe: cluster: reservation conflict") {
		t.Fatalf("exit %d, results %v", code, k8sResults(checks))
	}

	// So does a confidential refusal for another reason (an operator's
	// setting may be wrong), or the role refusal cut short before the
	// node's phrase (the API cuts some messages at 200 bytes; this one is
	// longer), even where every node runs sealed guests. Neither asks for
	// the profiles: the client is never used.
	// The node's phrase under another code is not the node's refusal either.
	full := models.RefuseConfidentialCreate(&models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}, true).Error()
	for _, refused := range []*agenttools.Error{
		{Code: agenttools.CodeConfidentialRefused, Message: models.RefuseConfidentialEgress([]models.EgressRule{{Inspect: true}}).Error()},
		{Code: agenttools.CodeConfidentialRefused, Message: full[:200]},
		{Code: agenttools.CodeConflict, Message: full},
	} {
		if got := k8sSealedRefusal(context.Background(), nil, refused); got != error(refused) {
			t.Fatalf("%s %q: %v, want the error as it came", refused.Code, refused.Message, got)
		}
	}
	if !strings.HasSuffix(full, models.ConfidentialNeedsAWSRole) || len(full) <= 200 {
		t.Fatalf("the node's role refusal is %d bytes: %q", len(full), full)
	}
}

// A pool whose workers' settings say every Firecracker VM is a
// confidential guest (the live m2e-1208a pool, sealed; or open): the
// firecracker-nitro probe is skipped before any sandbox is made, and
// gVisor is still probed. A confidential node takes only creates with
// confidential set, and the probe is a plain create, so the server sends
// it only to a pool in direct mode. sandboxd's own rule decides: Nitro in
// confidential mode. A runtime that any other worker offers, or whose
// deciding settings the pod spec does not show, is still probed: its
// create may land where a probe runs, and verify does not guess. If the
// server finds no node in direct mode, the rule is a skip that names the
// hidden pools. If a server on an older build puts the create on a sealed
// node while a direct pool exists, the rule fails, naming that pool.
func TestK8sProbeSkipsSealedPoolsFromSettings(t *testing.T) {
	const (
		nitro  = "a firecracker-nitro sandbox cannot reach the worker, another pod or the Kubernetes API"
		gvisor = "a gvisor sandbox cannot reach the worker, another pod or the Kubernetes API"
	)
	conf := []string{"SB_HOST_RUNTIMES", "gvisor", "SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro", "SB_FIRECRACKER_NITRO_MODE", "confidential"}
	with := func(base []string, env ...string) []string { return append(slices.Clone(base), env...) }
	kms := with(conf, "SB_CONFIDENTIAL_KMS_KEY_ARN", "arn:aws:kms:us-east-1:000000000000:key/test")
	direct := with(kms, "SB_FIRECRACKER_NITRO_MODE", "direct")
	gvisorOnly := []string{"SB_HOST_RUNTIMES", "docker,gvisor"}
	// What the probe's create meets when it lands on a sealed KMS node
	// (k8sSealedRefusal's answer).
	landedSealed := fmt.Errorf("%w (the server refused the create: %s)", errK8sProbeSealed, agenttools.CodeConfidentialRefused)
	// What the probe's create meets when the install's create policy runs
	// no firecracker-nitro sandbox.
	policyRefused := errors.New(`api 403: create refused by policy rule "runtimes": runtime "firecracker-nitro" is not allowed on this server`)
	// What the probe's create meets when no worker runs Nitro in direct
	// mode (k8sConfidentialOnlyRefusal's answer).
	confidentialOnly := k8sConfidentialOnlyRefusal(&agenttools.Error{Code: models.ErrorCodePlacementUnsatisfiable, Message: models.NitroDirectUnavailableError(false).Error()})
	if !errors.Is(confidentialOnly, errK8sProbeConfidentialOnly) {
		t.Fatalf("the server's no-direct-node refusal reads as %v", confidentialOnly)
	}
	worker := k8sWorkerPod
	// A hidden-pool note, as a sealed skip ends with it.
	hidden := func(pools string, plural bool) string {
		if plural {
			return "; the settings of worker pools " + pools + " are hidden (from a Secret or a ConfigMap), so they may be untested"
		}
		return "; the settings of worker pool " + pools + " are hidden (from a Secret or a ConfigMap), so it may be untested"
	}
	plainNitro := []string{"SB_HOST_RUNTIMES", "gvisor", "SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "nitro"}
	// A server pod with a sealed worker's settings: not a worker, so no pool.
	server := worker("srv-0", "", kms...)
	server.Metadata.Labels[k8sComponent] = "server"
	for _, tc := range []struct {
		name     string
		pods     []k8sPod
		nitroErr error  // what the firecracker-nitro probe returns if it is made
		want     string // the start of the firecracker-nitro line
		ends     string // its end, when set
		made     bool   // a firecracker-nitro probe sandbox is asked for
	}{
		{name: "KMS, so sealed by default; a server's settings are not a pool's", pods: []k8sPod{worker("c-0", "conf", kms...), worker("c-1", "conf", kms...), server},
			want: "skip: worker pool conf runs only confidential firecracker-nitro sandboxes, which take only creates with confidential set, and the probe is a plain create, so verify does not test this pool's walls from one (read from the workers' settings; no probe sandbox was made)"},
		{name: "sealed by name, without KMS", pods: []k8sPod{worker("c-0", "conf", with(conf, "SB_FIRECRACKER_NITRO_PROFILE", " Sealed ")...)}, want: "skip: worker pool conf runs only"},
		{name: "the mode in capitals", pods: []k8sPod{worker("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_MODE", " Confidential ")...)}, want: "skip: worker pool conf runs only"},
		{name: "two sealed pools and a gVisor one", pods: []k8sPod{worker("a-0", "a", kms...), worker("b-0", "b", kms...), worker("g-0", "general", gvisorOnly...)},
			want: "skip: worker pools a, b run only confidential firecracker-nitro sandboxes, which take only creates with confidential set, and the probe is a plain create, so verify does not test these pools' walls"},
		{name: "single mode", pods: []k8sPod{worker("w", "", kms...)}, want: "skip: worker pool (single mode) runs only"},
		{name: "sealed by name, the KMS key from a Secret", pods: []k8sPod{worker("c-0", "conf", with(conf, "SB_FIRECRACKER_NITRO_PROFILE", "sealed", "SB_CONFIDENTIAL_KMS_KEY_ARN", k8sFromSecret)...)},
			want: "skip: worker pool conf runs only"},
		{name: "plain values win over envFrom", pods: []k8sPod{worker("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", "sealed", k8sEnvFrom, "worker-settings")...)},
			want: "skip: worker pool conf runs only"},
		// A hidden switch or backend that a shown one already rules out
		// leaves nothing unknown: the sealed pool is still skipped first.
		{name: "beside a pool with Firecracker off and its backend hidden", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("g-0", "general", "SB_ENABLE_FIRECRACKER", "false", "SB_FIRECRACKER_BACKEND", k8sFromSecret)}, want: "skip: worker pool conf runs only"},
		{name: "beside a KVM pool whose switch is hidden", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("k-0", "kvm", "SB_ENABLE_FIRECRACKER", k8sFromSecret, "SB_FIRECRACKER_BACKEND", "kvm")}, want: "skip: worker pool conf runs only"},
		// The profile does not matter: sealed, open or hidden, a
		// confidential pool never takes the probe's plain create.
		{name: "the KMS key plain, and envFrom may name the profile", pods: []k8sPod{worker("c-0", "conf", with(kms, k8sEnvFrom, "worker-settings")...)},
			want: "skip: worker pool conf runs only"},
		{name: "KMS with the open profile", pods: []k8sPod{worker("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", "open")...)}, want: "skip: worker pool conf runs only"},
		{name: "confidential without KMS is open", pods: []k8sPod{worker("c-0", "conf", conf...)}, want: "skip: worker pool conf runs only"},
		{name: "Nitro in direct mode", pods: []k8sPod{worker("n-0", "nitro", direct...)}, want: "pass:", made: true},
		{name: "no worker offers it", pods: []k8sPod{worker("g-0", "general", gvisorOnly...)}, want: "pass:", made: true},
		// No worker offers it by its settings, yet the create lands on a
		// sealed node: a skip, with no pool to name.
		{name: "no worker offers it, and the create lands on a sealed node", pods: []k8sPod{worker("g-0", "general", gvisorOnly...)},
			nitroErr: landedSealed, made: true, want: "skip: " + landedSealed.Error(), ends: landedSealed.Error()},
		{name: "a sealed pool beside a plain one, the create lands on the plain one", pods: []k8sPod{worker("c-0", "conf", kms...), worker("n-0", "nitro", direct...)},
			want: "pass:", made: true},
		{name: "a sealed pool beside a plain one, the create lands on the sealed one", pods: []k8sPod{worker("c-0", "conf", kms...), worker("n-0", "nitro", direct...)},
			nitroErr: landedSealed, made: true,
			want: "fail: " + landedSealed.Error() + "; but worker pool nitro runs firecracker-nitro sandboxes a probe can run in, and their walls went untested: run verify again, as each create may land on another worker"},
		{name: "two plain pools, the create lands on the sealed one", pods: []k8sPod{worker("c-0", "conf", kms...), worker("n-0", "nitro", direct...), worker("m-0", "nitro-2", direct...)},
			nitroErr: landedSealed, made: true, want: "fail: " + landedSealed.Error() + "; but worker pools nitro, nitro-2 run firecracker-nitro sandboxes"},
		{name: "the KMS key from a Secret", pods: []k8sPod{worker("c-0", "conf", with(conf, "SB_CONFIDENTIAL_KMS_KEY_ARN", k8sFromSecret)...)},
			want: "skip: worker pool conf runs only"},
		{name: "the profile from a Secret", pods: []k8sPod{worker("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret)...)},
			want: "skip: worker pool conf runs only"},
		{name: "no KMS key or profile in env, and envFrom", pods: []k8sPod{worker("c-0", "conf", with(conf, k8sEnvFrom, "worker-settings")...)},
			want: "skip: worker pool conf runs only"},
		// The pod spec does not show a deciding setting: no guess, so the
		// probe is made, and its own answer decides. A sealed answer, or
		// the server finding no node in direct mode, names the hidden
		// pools, which may be plain Nitro left untested.
		{name: "the mode from a Secret", pods: []k8sPod{worker("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...)}, want: "pass:", made: true},
		{name: "the backend from a Secret", pods: []k8sPod{worker("c-0", "conf", with(kms, "SB_FIRECRACKER_BACKEND", k8sFromSecret)...)}, want: "pass:", made: true},
		{name: "the mode from a Secret, and no node in direct mode", pods: []k8sPod{worker("c-0", "conf", with(kms, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...)},
			nitroErr: confidentialOnly, made: true, want: "skip: " + confidentialOnly.Error(), ends: hidden("conf", false)},
		{name: "a confidential pool beside one it cannot read, and no node in direct mode", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("x-0", "other", with(plainNitro, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...)},
			nitroErr: confidentialOnly, made: true, want: "skip: " + confidentialOnly.Error(), ends: hidden("other", false)},
		{name: "no worker offers it by its settings, and no node in direct mode", pods: []k8sPod{worker("g-0", "general", gvisorOnly...)},
			nitroErr: confidentialOnly, made: true, want: "skip: " + confidentialOnly.Error(), ends: confidentialOnly.Error()},
		// The settings show a direct pool, yet the server found no node in
		// direct mode: its workers took no probe, so the rule fails.
		{name: "a direct pool, and the server finds no node in direct mode", pods: []k8sPod{worker("c-0", "conf", kms...), worker("n-0", "nitro", direct...)},
			nitroErr: confidentialOnly, made: true,
			want: "fail: " + confidentialOnly.Error() + "; but by the workers' settings worker pool nitro runs firecracker-nitro in direct mode, and its walls went untested"},
		{name: "two direct pools, and the server finds no node in direct mode", pods: []k8sPod{worker("n-0", "nitro", direct...), worker("m-0", "nitro-2", direct...)},
			nitroErr: confidentialOnly, made: true,
			want: "fail: " + confidentialOnly.Error() + "; but by the workers' settings worker pools nitro, nitro-2 run firecracker-nitro in direct mode, and their walls"},
		{name: "a sealed pool beside one it cannot read", pods: []k8sPod{worker("c-0", "conf", kms...), worker("x-0", "other", with(plainNitro, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...)},
			nitroErr: landedSealed, made: true, want: "skip: " + landedSealed.Error(), ends: hidden("other", false)},
		// The note is for a confidential skip only. A create policy that
		// runs no firecracker-nitro sandbox tests no pool, hidden or not:
		// its skip says so, and names no pool.
		{name: "the create policy refuses it, beside a pool it cannot read", pods: []k8sPod{worker("x-0", "other", with(plainNitro, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...)},
			nitroErr: policyRefused, made: true, want: "skip: the create policy allows no firecracker-nitro sandbox: " + policyRefused.Error(), ends: policyRefused.Error()},
		// Its settings read as firecracker on KVM, but the backend may be
		// nitro: it may offer firecracker-nitro.
		{name: "a sealed pool beside one whose backend is from a Secret", pods: []k8sPod{worker("c-0", "conf", kms...), worker("x-0", "other", with(kms, "SB_FIRECRACKER_BACKEND", k8sFromSecret)...)},
			want: "pass:", made: true},
		// The review's case: a plain Nitro pool whose Firecracker switch
		// is hidden reads as switched off, so the sealed pool alone was
		// skipped, and the plain one never tested.
		{name: "a sealed pool beside a plain one whose switch is from a Secret", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("n-0", "nitro", "SB_HOST_RUNTIMES", "gvisor", "SB_ENABLE_FIRECRACKER", k8sFromSecret, "SB_FIRECRACKER_BACKEND", "nitro")}, want: "pass:", made: true},
		{name: "a sealed pool beside a plain one whose switch envFrom may set", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("n-0", "nitro", "SB_HOST_RUNTIMES", "gvisor", "SB_FIRECRACKER_BACKEND", "nitro", k8sEnvFrom, "worker-settings")}, want: "pass:", made: true},
		{name: "a sealed pool beside a plain one whose switch is from a Secret, the create lands on the sealed one", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("n-0", "nitro", "SB_HOST_RUNTIMES", "gvisor", "SB_ENABLE_FIRECRACKER", k8sFromSecret, "SB_FIRECRACKER_BACKEND", "nitro")},
			nitroErr: landedSealed, made: true, want: "skip: " + landedSealed.Error(), ends: hidden("nitro", false)},
		// The review's other case: the plain pool's mode is hidden, and the
		// create lands on the sealed node. A skip by design, which names it.
		{name: "a sealed pool beside one whose mode is hidden, the create lands on the sealed one", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("n-0", "nitro", with(plainNitro, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...)},
			nitroErr: landedSealed, made: true, want: "skip: " + landedSealed.Error(), ends: hidden("nitro", false)},
		{name: "two hidden pools, the create lands on the sealed one", pods: []k8sPod{worker("c-0", "conf", kms...),
			worker("n-0", "nitro", with(plainNitro, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret)...), worker("m-0", "nitro-2", with(plainNitro, k8sEnvFrom, "worker-settings")...)},
			nitroErr: landedSealed, made: true, want: "skip: " + landedSealed.Error(), ends: hidden("nitro, nitro-2", true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodK8s()
			f.probeErrs = map[string]error{"firecracker-nitro": tc.nitroErr}
			o := k8sOpts
			o.probeRuntimes = []string{"gvisor", "firecracker-nitro"}
			got := k8sResults(k8sProbe(context.Background(), f.env(), tc.pods, o))
			made := slices.ContainsFunc(f.commands, func(c string) bool { return strings.HasPrefix(c, "firecracker-nitro ") })
			switch {
			case !strings.HasPrefix(got[gvisor], "pass:") || !strings.HasPrefix(f.commands[0], "gvisor "):
				t.Fatalf("the gvisor probe did not run: %v %v", got, f.commands)
			case made != tc.made || !strings.HasPrefix(got[nitro], tc.want) || !strings.HasSuffix(got[nitro], tc.ends):
				t.Fatalf("made a sandbox: %v, want %v; result %q, want it to start %q and end %q", made, tc.made, got[nitro], tc.want, tc.ends)
			}
		})
	}

	// Whether a worker offers firecracker-nitro: the switch and the backend
	// decide, and SB_HOST_RUNTIMES does not; a hidden one leaves it unknown
	// unless the other, shown, rules it out.
	for _, tc := range []struct {
		name          string
		env           []string
		offers, known bool
	}{
		{"both shown, on and nitro", plainNitro, true, true},
		{"the runtime list hidden", with(plainNitro, "SB_HOST_RUNTIMES", k8sFromSecret), true, true},
		{"the switch hidden", with(plainNitro, "SB_ENABLE_FIRECRACKER", k8sFromSecret), false, false},
		{"the switch envFrom may set", []string{"SB_FIRECRACKER_BACKEND", "nitro", k8sEnvFrom, "worker-settings"}, false, false},
		{"the backend envFrom may set", []string{"SB_ENABLE_FIRECRACKER", "true", k8sEnvFrom, "worker-settings"}, false, false},
		{"the switch hidden, KVM shown", []string{"SB_ENABLE_FIRECRACKER", k8sFromSecret, "SB_FIRECRACKER_BACKEND", "kvm"}, false, true},
		{"the backend hidden, Firecracker off", []string{"SB_ENABLE_FIRECRACKER", "false", "SB_FIRECRACKER_BACKEND", k8sFromSecret}, false, true},
		{"both shown, on and KVM", []string{"SB_ENABLE_FIRECRACKER", "true", "SB_FIRECRACKER_BACKEND", "kvm"}, false, true},
	} {
		if offers, known := worker("w", "p", tc.env...).k8sOffersNitro(); offers != tc.offers || known != tc.known {
			t.Errorf("%s: offers %v, known %v; want %v, %v", tc.name, offers, known, tc.offers, tc.known)
		}
	}

	// Which settings decide, and which do not: a setting the pod spec does
	// not show makes the answer unknown only when the answer needs it.
	for _, tc := range []struct {
		name        string
		env         []string
		conf, known bool
	}{
		{"KVM, the KMS key from a Secret", []string{"SB_FIRECRACKER_BACKEND", "kvm", "SB_CONFIDENTIAL_KMS_KEY_ARN", k8sFromSecret}, false, true},
		{"direct mode, the profile from a Secret", with(direct, "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret), false, true},
		{"Nitro, no mode: direct", plainNitro, false, true},
		{"the backend from envFrom", []string{k8sEnvFrom, "worker-settings"}, false, false},
		{"the mode from envFrom", []string{"SB_FIRECRACKER_BACKEND", "nitro", k8sEnvFrom, "worker-settings"}, false, false},
		{"the mode from a Secret", with(plainNitro, "SB_FIRECRACKER_NITRO_MODE", k8sFromSecret), false, false},
		{"confidential, the profile from a Secret", with(conf, "SB_FIRECRACKER_NITRO_PROFILE", k8sFromSecret), true, true},
		{"confidential with KMS", kms, true, true},
	} {
		if conf, known := worker("w", "p", tc.env...).k8sConfidentialNitro(); conf != tc.conf || known != tc.known {
			t.Errorf("%s: confidential %v, known %v; want %v, %v", tc.name, conf, known, tc.conf, tc.known)
		}
	}

	// Only the server's no-direct-node refusal is that skip: the same code
	// for a placement rule, or the phrase under another code, is not.
	for _, other := range []error{
		&agenttools.Error{Code: models.ErrorCodePlacementUnsatisfiable, Message: models.PlacementUnsatisfiableError(map[string]string{"zone": "a"}).Error()},
		&agenttools.Error{Code: agenttools.CodeConflict, Message: models.NitroDirectUnavailableError(false).Error()},
		errors.New(models.NitroConfidentialOnly),
	} {
		if got := k8sConfidentialOnlyRefusal(other); got != nil {
			t.Errorf("%v reads as %v", other, got)
		}
	}

	// Only the sealed runtime: no sandbox is made, nothing is probed, and
	// that fails.
	f := goodK8s()
	o := k8sOpts
	o.probeRuntimes = []string{"firecracker-nitro"}
	checks := k8sProbe(context.Background(), f.env(), []k8sPod{worker("c-0", "conf", kms...)}, o)
	if last := checks[len(checks)-1]; len(f.commands) != 0 || last.Name != nitro || last.Result != k8sFail || last.Detail != k8sNothingProbed {
		t.Fatalf("commands %v, last check %+v", f.commands, last)
	}
}

// verify reads a worker's privilege mode as sandboxd does (#2468): the
// agent's last SB_PRIVILEGE_MODE (the kubelet gives the container the last
// value), trimmed and lowercased (privmode.Parse). A value sandboxd
// refuses is reported as invalid; another container's value is not read.
func TestK8sPrivilegeModeReadsLikeSandboxd(t *testing.T) {
	pod := func(agent, runtime []string) k8sPod {
		var p k8sPod
		p.Metadata.Labels = map[string]string{k8sComponent: "worker"}
		env := func(vals []string) []k8sEnvVar {
			var out []k8sEnvVar
			for _, v := range vals {
				out = append(out, k8sEnvVar{Name: "SB_PRIVILEGE_MODE", Value: v})
			}
			return out
		}
		p.Spec.Containers = []k8sContainer{{Name: "runtime", Env: env(runtime)}, {Name: "agent", Env: env(agent)}}
		return p
	}
	for _, tc := range []struct {
		name           string
		agent, runtime []string
		want           string
	}{
		{"unset", nil, nil, "single"},
		{"split", []string{"split"}, nil, "split"},
		{"set twice, the last one differs", []string{"split", "single"}, nil, "single"},
		{"set twice, split last", []string{"single", "split"}, nil, "split"},
		{"other case", []string{"Split"}, nil, "split"},
		{"spaces", []string{" split "}, nil, "split"},
		{"other case and spaces, single", []string{" SINGLE"}, nil, "single"},
		{"empty", []string{""}, nil, "single"},
		{"a value sandboxd refuses", []string{"spilt"}, nil, "invalid"},
		{"another container's value", nil, []string{"split"}, "single"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pod(tc.agent, tc.runtime).k8sPrivilegeMode(); got != tc.want {
				t.Fatalf("k8sPrivilegeMode = %q, want %q", got, tc.want)
			}
		})
	}
	got := k8sPrivilegeModes([]k8sPod{pod([]string{"spilt"}, nil), pod([]string{"Split"}, nil)})
	if got.Result != k8sPass || got.Detail != "(single mode): split 1, invalid 1" {
		t.Fatalf("report = %+v", got)
	}
}

// verify's probe reaches the bridge gateway of the range sandboxd uses
// (#2468): the agent's last SB_CONTAINERD_BRIDGE_SUBNET, trimmed. Empty
// is unset, and sandboxd takes the default range; another container's
// value is not read.
func TestK8sProbeBridgeReadsLikeSandboxd(t *testing.T) {
	const agentEnv = `"env":[{"name":"SB_CONTAINERD_BRIDGE_SUBNET","value":"10.200.0.0/16"},`
	for _, tc := range []struct {
		name, env, runtime string
		gateway, not       string
	}{
		{"set once", agentEnv, "", "10.200.0.1:21212", "10.88.0.1:21212"},
		{"set twice, the last one differs", agentEnv + `{"name":"SB_CONTAINERD_BRIDGE_SUBNET","value":"10.210.0.0/16"},`, "", "10.210.0.1:21212", "10.200.0.1:21212"},
		{"set, then empty", agentEnv + `{"name":"SB_CONTAINERD_BRIDGE_SUBNET","value":""},`, "", "10.88.0.1:21212", "10.200.0.1:21212"},
		{"spaces", `"env":[{"name":"SB_CONTAINERD_BRIDGE_SUBNET","value":" 10.220.0.0/16 "},`, "", "10.220.0.1:21212", "10.88.0.1:21212"},
		{"only another container", `"env":[`, `"env":[{"name":"SB_CONTAINERD_BRIDGE_SUBNET","value":"10.230.0.0/16"}],`, "10.88.0.1:21212", "10.230.0.1:21212"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pods := strings.Replace(k8sGoodPods, agentEnv, tc.env, 1)
			if tc.runtime != "" {
				pods = strings.Replace(pods, `{"name":"runtime","image":"ghcr.io/aerol-ai/aerolvm-runtime:v1",`, `{"name":"runtime","image":"ghcr.io/aerol-ai/aerolvm-runtime:v1",`+tc.runtime, 1)
			}
			f := goodK8s()
			f.pods = pods
			k8sVerify(context.Background(), f.env(), k8sOpts)
			if len(f.commands) == 0 {
				t.Fatal("no probe ran")
			}
			if !strings.Contains(f.commands[0], tc.gateway) || strings.Contains(f.commands[0], tc.not) {
				t.Fatalf("probe = %s, want %s and not %s", f.commands[0], tc.gateway, tc.not)
			}
		})
	}
}

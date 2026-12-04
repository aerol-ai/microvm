package controller

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// Every node gets a stable DNS name under its role's headless Service and
// advertises it; gossip alone takes the pod's IP, at every start.
func TestStampGivesEveryNodeAStableName(t *testing.T) {
	c := testCluster()
	pool := &c.Spec.WorkerPools[0]
	withPodIP := mustTemplate(t, TemplateWorker)
	// The chart's pod-mode worker sets POD_IP itself: it stays once, and
	// before the gossip address that refers to it.
	withPodIP.Spec.Containers[1].Env = append([]corev1.EnvVar{podIPEnv()}, withPodIP.Spec.Containers[1].Env...)
	cases := []struct {
		name     string
		template corev1.PodTemplateSpec
		in       StampInput
		wantSub  string
		wantName string
	}{
		{name: "server that starts the cluster", template: mustTemplate(t, TemplateServer),
			in:      StampInput{Node: node("prod-server-0", v1.RoleServer, "", "z-a"), Namespace: testNS, Bootstrap: true, PVC: "data-prod-server-0"},
			wantSub: "prod-servers", wantName: "prod-server-0.prod-servers.aerolvm-system.svc"},
		{name: "server that joins", template: mustTemplate(t, TemplateServer),
			in:      StampInput{Node: node("prod-server-1", v1.RoleServer, "", "z-b"), Namespace: testNS, PVC: "data-prod-server-1"},
			wantSub: "prod-servers", wantName: "prod-server-1.prod-servers.aerolvm-system.svc"},
		{name: "gateway", template: mustTemplate(t, TemplateGateway),
			in:      StampInput{Node: node("prod-gateway-k2m4q", v1.RoleGateway, "", "z-b"), Namespace: testNS},
			wantSub: "prod-gateways", wantName: "prod-gateway-k2m4q.prod-gateways.aerolvm-system.svc"},
		{name: "worker in the worker namespace", template: mustTemplate(t, TemplateWorker),
			in:      StampInput{Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-c"), Namespace: testWorkerNS, Pool: pool},
			wantSub: "prod-workers", wantName: "prod-general-abcde.prod-workers.aerolvm-workers.svc"},
		{name: "worker beside the servers (no worker namespace)", template: mustTemplate(t, TemplateWorker),
			in:      StampInput{Node: node("prod-general-fghij", v1.RoleWorker, "general", "z-a"), Namespace: testNS, Pool: pool},
			wantSub: "prod-workers", wantName: "prod-general-fghij.prod-workers.aerolvm-system.svc"},
		{name: "pod-mode worker whose template sets POD_IP", template: withPodIP,
			in:      StampInput{Node: node("prod-general-klmno", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Pool: pool},
			wantSub: "prod-workers", wantName: "prod-general-klmno.prod-workers.aerolvm-workers.svc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			in.Cluster, in.Version, in.JoinURL, in.JoinCA = c, "v0.7.2", testJoinURL, testJoinCA
			pod, err := Stamp(tc.template, in)
			if err != nil {
				t.Fatal(err)
			}
			if pod.Spec.Hostname != in.Node.Name || pod.Spec.Subdomain != tc.wantSub {
				t.Fatalf("dns name %s.%s, want %s.%s", pod.Spec.Hostname, pod.Spec.Subdomain, in.Node.Name, tc.wantSub)
			}
			// The API server refuses a pod whose hostname or subdomain is
			// not a DNS label.
			for _, label := range []string{pod.Spec.Hostname, pod.Spec.Subdomain} {
				if errs := validation.IsDNS1123Label(label); len(errs) > 0 {
					t.Fatalf("%q: %v", label, errs)
				}
			}
			// The name the node advertises is the one Kubernetes publishes
			// for this pod: hostname.subdomain.namespace.svc.
			if got := pod.Spec.Hostname + "." + pod.Spec.Subdomain + "." + pod.Namespace + ".svc"; got != tc.wantName {
				t.Fatalf("published name %s, want %s", got, tc.wantName)
			}
			if setup := pod.Spec.InitContainers[len(pod.Spec.InitContainers)-1]; !strings.Contains(setup.Command[2], fmt.Sprintf("--advertise %q", tc.wantName)) {
				t.Fatalf("setup advertises: %s", setup.Command[2])
			}
			agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
			ips := 0
			for _, e := range agent.Env {
				if e.Name == "POD_IP" {
					ips++
					if e.ValueFrom == nil || e.ValueFrom.FieldRef == nil || e.ValueFrom.FieldRef.FieldPath != "status.podIP" {
						t.Fatalf("POD_IP = %+v", e)
					}
				}
			}
			if ips != 1 || env(agent, "SB_GOSSIP_ADVERTISE_ADDR") != "$(POD_IP):7001" || envIndex(agent, "POD_IP") > envIndex(agent, "SB_GOSSIP_ADVERTISE_ADDR") {
				t.Fatalf("gossip address env = %v", agent.Env)
			}
			// A gateway's or worker's internal URL is its pod IP at each
			// start; a server's stays its name, from cluster.env.
			wantInternal, wantAt := "https://$(POD_IP):7002", envIndex(agent, "POD_IP")
			if in.Node.Spec.Role == v1.RoleServer {
				wantInternal, wantAt = "<unset>", -1
			}
			if got := env(agent, "SB_CLUSTER_INTERNAL_ADVERTISE"); got != wantInternal || envIndex(agent, "SB_CLUSTER_INTERNAL_ADVERTISE") < wantAt {
				t.Fatalf("internal URL env = %q, want %q (%v)", got, wantInternal, agent.Env)
			}
		})
	}
}

// The cluster controller makes the headless Services that publish those
// names: the gateways' beside the servers, the workers' in the worker
// namespace. Both publish a pod before it is ready, since a node joins
// with its name before it is ready.
func TestClusterMakesNamesServices(t *testing.T) {
	cases := []struct {
		name     string
		workerNS string
		// wantWorkerNS is where the workers' Service is.
		wantWorkerNS string
	}{
		{name: "worker namespace of its own", workerNS: testWorkerNS, wantWorkerNS: testWorkerNS},
		{name: "workers beside the servers", workerNS: "", wantWorkerNS: testNS},
		{name: "worker namespace named as the cluster's", workerNS: testNS, wantWorkerNS: testNS},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _, cl := clusterRig(t, bootstrapped(testCluster()))
			r.WorkerNamespace = tc.workerNS
			reconcileCluster(t, r)
			want := []struct {
				name, ns, role string
			}{
				{"prod-gateways", testNS, v1.RoleGateway},
				{"prod-workers", tc.wantWorkerNS, v1.RoleWorker},
			}
			for _, w := range want {
				var svc corev1.Service
				if err := cl.Get(context.Background(), types.NamespacedName{Namespace: w.ns, Name: w.name}, &svc); err != nil {
					t.Fatalf("%s/%s: %v", w.ns, w.name, err)
				}
				if svc.Spec.ClusterIP != corev1.ClusterIPNone || !svc.Spec.PublishNotReadyAddresses {
					t.Fatalf("%s is not headless and published before ready: %+v", w.name, svc.Spec)
				}
				if len(svc.Spec.Selector) != 2 || svc.Spec.Selector[LabelCluster] != "prod" || svc.Spec.Selector[LabelComponent] != w.role {
					t.Fatalf("%s selector = %v", w.name, svc.Spec.Selector)
				}
				if svc.Labels[LabelCluster] != "prod" || svc.Labels[LabelManagedBy] != "aerolvm-operator" {
					t.Fatalf("%s labels = %v", w.name, svc.Labels)
				}
				// An owner reference cannot cross namespaces: only the
				// cluster's own namespace has one.
				if owned := len(svc.OwnerReferences) == 1 && svc.OwnerReferences[0].Name == "prod"; owned != (w.ns == testNS) {
					t.Fatalf("%s in %s owner refs = %v", w.name, w.ns, svc.OwnerReferences)
				}
				// Set back on the next pass when someone changed it.
				svc.Spec.Selector = map[string]string{"x": "y"}
				svc.Spec.PublishNotReadyAddresses = false
				if err := cl.Update(context.Background(), &svc); err != nil {
					t.Fatal(err)
				}
			}
			reconcileCluster(t, r)
			for _, w := range want {
				var svc corev1.Service
				if err := cl.Get(context.Background(), types.NamespacedName{Namespace: w.ns, Name: w.name}, &svc); err != nil {
					t.Fatal(err)
				}
				if svc.Spec.Selector[LabelComponent] != w.role || !svc.Spec.PublishNotReadyAddresses {
					t.Fatalf("%s not set back: %+v", w.name, svc.Spec)
				}
			}
		})
	}
}

// kubeletEnv is env as the kubelet gives it to a container: POD_IP from the
// pod's status, and each $(NAME) replaced by an earlier variable's value.
func kubeletEnv(env []corev1.EnvVar, podIP string) []string {
	seen := map[string]string{}
	var out []string
	for _, e := range env {
		v := e.Value
		if e.ValueFrom != nil {
			if e.ValueFrom.FieldRef == nil || e.ValueFrom.FieldRef.FieldPath != "status.podIP" {
				continue
			}
			v = podIP
		}
		for name, val := range seen {
			v = strings.ReplaceAll(v, "$("+name+")", val)
		}
		seen[e.Name] = v
		out = append(out, e.Name+"="+v)
	}
	return out
}

// kubeletCommand is a command line as the kubelet runs it: each $(NAME) of
// the container's env replaced by its value.
func kubeletCommand(cmd string, env []string) string {
	for _, kv := range env {
		name, val, _ := strings.Cut(kv, "=")
		cmd = strings.ReplaceAll(cmd, "$("+name+")", val)
	}
	return cmd
}

// chartLoader is the agent's start lines in the chart template file that
// load sandboxd.env, then cluster.env, then the pod's own settings over
// both.
func chartLoader(t *testing.T, file string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "charts", "aerolvm", "templates", file))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, `pod_env="$(export -p)"`)
	end := strings.Index(text, `eval "$pod_env"`)
	if start < 0 || end < start {
		t.Fatalf("%s: no loader", file)
	}
	var lines []string
	for _, l := range strings.Split(text[start:end+len(`eval "$pod_env"`)], "\n") {
		lines = append(lines, strings.TrimSpace(l))
	}
	return strings.Join(lines, "\n")
}

// stubJoin stands in for `sandboxd join --files-only`: it writes
// cluster.env's addresses from --advertise as internal/nodejoin's
// addressSettings does, and counts its runs.
const stubJoin = `#!/bin/sh
adv=""; id=""
while [ $# -gt 0 ]; do
  case "$1" in
    --advertise) adv="$2"; shift ;;
    --node-id) id="$2"; shift ;;
  esac
  shift
done
cat > ETC/cluster.env <<EOF
SB_ENABLE_CLUSTER=true
SB_NODE_ID=$id
SB_API_ADVERTISE_URL=http://$adv:$SB_API_PORT
SB_DATA_PLANE_ADVERTISE_HOST=$adv
SB_RAFT_ADVERTISE_ADDR=$adv:7000
SB_GOSSIP_ADVERTISE_ADDR=$adv:7001
SB_CLUSTER_INTERNAL_ADVERTISE=https://$adv:7002
EOF
echo joined >> ETC/joins
`

// A gateway or worker whose machine restarts comes back with a new pod IP
// and the same files. cluster.env keeps the DNS name, untouched; the
// agent's settings, loaded as the chart's start lines load them, give the
// cluster that name for the addresses it stores with sandboxes (API, data
// plane), and the new IP for the ones only gossip carries (gossip,
// internal URL).
func TestStableAddressesAcrossARestart(t *testing.T) {
	for _, sh := range []string{"/bin/sh", "/bin/bash"} {
		if _, err := os.Stat(sh); err != nil {
			t.Skipf("no %s", sh)
		}
	}
	c := testCluster()
	cases := []struct {
		name     string
		template string
		chart    string
		in       StampInput
		dns      string
	}{
		{name: "gateway", template: TemplateGateway, chart: "_controlpod.tpl",
			in:  StampInput{Node: node("prod-gateway-k2m4q", v1.RoleGateway, "", "z-a"), Namespace: testNS},
			dns: "prod-gateway-k2m4q.prod-gateways.aerolvm-system.svc"},
		{name: "worker", template: TemplateWorker, chart: "_workerpod.tpl",
			in:  StampInput{Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Pool: &c.Spec.WorkerPools[0]},
			dns: "prod-general-abcde.prod-workers.aerolvm-workers.svc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			in.Cluster, in.Version, in.JoinURL, in.JoinCA = c, "v0.7.2", testJoinURL, testJoinCA
			pod, err := Stamp(mustTemplate(t, tc.template), in)
			if err != nil {
				t.Fatal(err)
			}
			setup := pod.Spec.InitContainers[len(pod.Spec.InitContainers)-1]
			agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
			etc, bin := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "sandboxd"), []byte(strings.ReplaceAll(stubJoin, "ETC", etc)), 0o755); err != nil {
				t.Fatal(err)
			}
			path := "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")
			loader := strings.ReplaceAll(chartLoader(t, tc.chart), "/etc/sandboxd", etc) + "\nenv | grep '_ADVERTISE' | sort"
			var firstFiles string
			for i, podIP := range []string{"10.244.1.7", "10.244.2.9", "10.244.3.4"} {
				setupEnv := kubeletEnv(setup.Env, podIP)
				cmd := exec.Command("/bin/sh", "-c", kubeletCommand(strings.ReplaceAll(setup.Command[2], "/etc/sandboxd", etc), setupEnv))
				cmd.Env = append([]string{path}, setupEnv...)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("setup at start %d: %v: %s", i+1, err, out)
				}
				files, err := os.ReadFile(filepath.Join(etc, "cluster.env"))
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					firstFiles = string(files)
				}
				// The name never changes, so nothing rewrites cluster.env,
				// and no pod IP is in it.
				if string(files) != firstFiles || strings.Contains(string(files), "10.244.") || !strings.Contains(string(files), "SB_DATA_PLANE_ADVERTISE_HOST="+tc.dns+"\n") {
					t.Fatalf("cluster.env at start %d:\n%s", i+1, files)
				}
				run := exec.Command("/bin/bash", "-c", loader)
				run.Env = append([]string{"PATH=" + os.Getenv("PATH")}, kubeletEnv(agent.Env, podIP)...)
				out, err := run.CombinedOutput()
				if err != nil {
					t.Fatalf("agent start %d: %v: %s", i+1, err, out)
				}
				want := strings.Join([]string{
					"SB_API_ADVERTISE_URL=http://" + tc.dns + ":21212",
					"SB_CLUSTER_INTERNAL_ADVERTISE=https://" + podIP + ":7002",
					"SB_DATA_PLANE_ADVERTISE_HOST=" + tc.dns,
					"SB_GOSSIP_ADVERTISE_ADDR=" + podIP + ":7001",
					"SB_RAFT_ADVERTISE_ADDR=" + tc.dns + ":7000",
				}, "\n") + "\n"
				if string(out) != want {
					t.Fatalf("agent's addresses at start %d (pod IP %s):\n%s\nwant:\n%s", i+1, podIP, out, want)
				}
			}
			joins, err := os.ReadFile(filepath.Join(etc, "joins"))
			if err != nil || string(joins) != "joined\n" {
				t.Fatalf("joins = %q %v: the node joins once", joins, err)
			}
		})
	}
}

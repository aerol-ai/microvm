package controller

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

func mustTemplate(t *testing.T, role string) corev1.PodTemplateSpec {
	t.Helper()
	tm, err := ParsePodTemplate(templates(t).Data[role])
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

func env(c corev1.Container, name string) string {
	for _, e := range c.Env {
		if e.Name == name {
			return e.Value
		}
	}
	return "<unset>"
}

func node(name, role, pool, zone string) *v1.AerolNode {
	return &v1.AerolNode{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS},
		Spec: v1.AerolNodeSpec{Cluster: "prod", Role: role, Pool: pool, Zone: zone}}
}

func TestParsePodTemplate(t *testing.T) {
	if _, err := ParsePodTemplate(" "); err == nil {
		t.Fatal("empty template accepted")
	}
	if _, err := ParsePodTemplate("spec: {containers: [{name: x}]}"); err == nil || !strings.Contains(err.Error(), "agent") {
		t.Fatalf("no agent = %v", err)
	}
	if _, err := ParsePodTemplate("spec: {nope: 1}"); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestStampServer(t *testing.T) {
	c := testCluster()
	n := node("prod-server-0", v1.RoleServer, "", "z-a")
	pod, err := Stamp(mustTemplate(t, TemplateServer), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: n, Namespace: testNS, Version: "v0.7.2", Bootstrap: true, PVC: "data-prod-server-0"})
	if err != nil {
		t.Fatal(err)
	}
	agent := pod.Spec.Containers[0]
	if agent.Image != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Fatalf("image %s", agent.Image)
	}
	for k, want := range map[string]string{"SB_NODE_ID": "prod-server-0", "SB_NODE_ROLE": "server", "SB_NODE_ZONE": "z-a", "SB_CELL_ID": "3", "SB_UPGRADE_DRIVER": "operator", "SB_API_PORT": "21212"} {
		if got := env(agent, k); got != want {
			t.Fatalf("%s = %q, want %q", k, got, want)
		}
	}
	// Gossip advertises the pod IP (memberlist needs an IP), set by the
	// kubelet before the value that refers to it; Raft keeps the DNS name.
	if env(agent, "SB_GOSSIP_ADVERTISE_ADDR") != "$(POD_IP):7001" || envIndex(agent, "POD_IP") < 0 ||
		envIndex(agent, "POD_IP") > envIndex(agent, "SB_GOSSIP_ADVERTISE_ADDR") {
		t.Fatalf("server gossip address env = %v", agent.Env)
	}
	if pod.Spec.Hostname != "prod-server-0" || pod.Spec.Subdomain != "prod-servers" {
		t.Fatalf("dns name %s.%s", pod.Spec.Hostname, pod.Spec.Subdomain)
	}
	setup := pod.Spec.InitContainers[0]
	if setup.Name != SetupContainer || !strings.Contains(setup.Command[2], "sandboxd init --files-only --role server --node-id prod-server-0 --advertise \"prod-server-0.prod-servers.aerolvm-system.svc\"") {
		t.Fatalf("setup = %v", setup.Command)
	}
	podIPs := 0
	for _, e := range setup.Env {
		if e.Name == "POD_IP" {
			podIPs++
		}
	}
	if envIndex(setup, "POD_IP") != 0 || podIPs != 1 {
		t.Fatalf("setup env: POD_IP once and first: %v", setup.Env)
	}
	for _, v := range pod.Spec.Volumes {
		if (v.Name == StateVolume || v.Name == EtcVolume) && (v.PersistentVolumeClaim == nil || v.PersistentVolumeClaim.ClaimName != "data-prod-server-0") {
			t.Fatalf("volume %s not on the claim: %+v", v.Name, v.VolumeSource)
		}
	}
	for _, m := range setup.VolumeMounts {
		if m.Name == EtcVolume && m.SubPath != "etc" {
			t.Fatalf("etc subPath %q", m.SubPath)
		}
	}
	terms := pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) != 1 || terms[0].MatchExpressions[0].Values[0] != "z-a" {
		t.Fatalf("zone pin = %+v", terms)
	}

	// A server that joins: it asks the operator for its token (§15.2), with
	// its own ServiceAccount token for the operator's audience; no Secret.
	joiner, err := Stamp(mustTemplate(t, TemplateServer), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-1", v1.RoleServer, "", "z-b"), Namespace: testNS, Version: "v0.7.2", PVC: "data-prod-server-1"})
	if err != nil {
		t.Fatal(err)
	}
	checkJoinsFromOperator(t, joiner, "server")

	// No URL or CA from the operator: no pod that could never join.
	if _, err := Stamp(mustTemplate(t, TemplateServer), StampInput{Cluster: c, Node: node("prod-server-1", v1.RoleServer, "", "z-b"), Namespace: testNS, Version: "v0.7.2", PVC: "data-prod-server-1"}); err == nil {
		t.Fatal("a joining server stamped without the operator's join URL and CA")
	}

	// Maintenance: the volume, a holding process, no setup (C22).
	held, err := Stamp(mustTemplate(t, TemplateServer), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: n, Namespace: testNS, Version: "v0.7.2", Maintenance: true, PVC: "data-prod-server-0"})
	if err != nil || len(held.Spec.InitContainers) != 0 || !strings.Contains(strings.Join(held.Spec.Containers[0].Command, " "), "sleep") || held.Labels[v1.AnnotationMaintenance] != "true" {
		t.Fatalf("maintenance pod = %+v %v", held.Spec, err)
	}

	if _, err := Stamp(mustTemplate(t, TemplateServer), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: n, Namespace: testNS}); err == nil {
		t.Fatal("server without a claim accepted")
	}
}

// TestServerPodNodeIDIsThePodName pins SB_NODE_ID to the pod's name, which
// is the AerolNode's name, on every server pod the operator renders, in
// every mode it renders one: a new cluster's first server and a joining
// one, held for maintenance or not, with a Raft log claim or not, and in a
// plain cluster, one with an external CA, a control-only cell, a
// federation and a create policy, and with a template that sets
// SB_NODE_ID itself. Something outside the operator relies on it: a router
// that reads the servers' EndpointSlices maps each endpoint's targetRef, a
// pod name, to the node id it routes to, with no lookup in between. The
// restore pod is the one server pod with another name, and it is in none
// of the servers' Services.
func TestServerPodNodeIDIsThePodName(t *testing.T) {
	withPolicy := testCluster()
	withPolicy.Spec.Security.CreatePolicy = &corev1.LocalObjectReference{Name: "prod-create-policy"}
	everything := federated(externalCACluster())
	everything.Spec.Security.CreatePolicy = &corev1.LocalObjectReference{Name: "prod-create-policy"}
	clusters := []struct {
		name string
		c    *v1.AerolCluster
	}{
		{"plain", testCluster()},
		{"external CA", externalCACluster()},
		{"control-only cell", controlOnlyCluster()},
		{"federation", federated(testCluster())},
		{"create policy", withPolicy},
		{"federation, external CA and create policy", everything},
	}
	// ownID is a template that sets the node's id and name itself: the
	// operator's values must replace them.
	ownID := mustTemplate(t, TemplateServer)
	agent := &ownID.Spec.Containers[containerIndex(ownID.Spec.Containers, AgentContainer)]
	agent.Env = append(agent.Env, corev1.EnvVar{Name: "SB_NODE_ID", Value: "from-the-template"}, corev1.EnvVar{Name: "SB_NODE_NAME", Value: "from-the-template"})
	templates := map[string]corev1.PodTemplateSpec{"the chart's template": mustTemplate(t, TemplateServer), "a template that sets SB_NODE_ID": ownID}

	rendered := 0
	for _, cl := range clusters {
		for tname, tpl := range templates {
			for _, server := range []int{0, 2} {
				for _, maint := range []bool{false, true} {
					for _, logPVC := range []string{"", "raftlog"} {
						c := cl.c
						n := node(ServerName(c.Name, server), v1.RoleServer, "", c.Spec.Zones[server])
						in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: n, Namespace: c.Namespace,
							Version: "v0.7.2", Bootstrap: server == 0, Maintenance: maint, PVC: PVCName(n.Name)}
						if logPVC != "" {
							in.LogPVC = logPVC + "-" + n.Name
						}
						mode := fmt.Sprintf("%s, %s, %s, maintenance %v, log claim %q", cl.name, tname, n.Name, maint, in.LogPVC)
						pod, err := Stamp(tpl, in)
						if err != nil {
							t.Fatalf("%s: %v", mode, err)
						}
						rendered++
						checkNodeIDIsPodName(t, mode, c, n, pod)
					}
				}
			}
		}
	}
	if want := len(clusters) * len(templates) * 2 * 2 * 2; rendered != want {
		t.Fatalf("rendered %d server pods, want %d", rendered, want)
	}

	// The restore pod runs sandboxd restore for server 0 under its own
	// name. It carries no server label, so no server EndpointSlice lists it.
	restore, err := restorePod(restoreTemplate(t), restoreCluster(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if restore.Name == ServerName("prod", 0) || restore.Labels[LabelComponent] == v1.RoleServer {
		t.Fatalf("restore pod %s with component %q: a server Service would select it", restore.Name, restore.Labels[LabelComponent])
	}
}

// checkNodeIDIsPodName checks one server pod: its name is the AerolNode's,
// the servers' Services select it (so its name reaches their
// EndpointSlices), and every container that sets SB_NODE_ID sets it to
// that name, as a plain value. Setup passes the same id to sandboxd init.
func checkNodeIDIsPodName(t *testing.T, mode string, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod) {
	t.Helper()
	if pod.Name != n.Name || pod.Labels[LabelNode] != n.Name {
		t.Fatalf("%s: pod %q, node label %q, want the AerolNode's name %q", mode, pod.Name, pod.Labels[LabelNode], n.Name)
	}
	if pod.Labels[LabelCluster] != c.Name || pod.Labels[LabelComponent] != v1.RoleServer {
		t.Fatalf("%s: labels %v: the servers' Services would not select this pod", mode, pod.Labels)
	}
	agentSets := 0
	for _, ctr := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		for _, e := range ctr.Env {
			if e.Name != "SB_NODE_ID" {
				continue
			}
			if e.Value != pod.Name || e.ValueFrom != nil {
				t.Fatalf("%s: container %s has SB_NODE_ID %q (from %v), want the pod's name %q", mode, ctr.Name, e.Value, e.ValueFrom, pod.Name)
			}
			if ctr.Name == AgentContainer {
				agentSets++
			}
		}
		if ctr.Name == SetupContainer && !strings.Contains(strings.Join(ctr.Command, " "), "--node-id "+pod.Name+" ") {
			t.Fatalf("%s: setup does not pass --node-id %s: %v", mode, pod.Name, ctr.Command)
		}
	}
	if agentSets != 1 {
		t.Fatalf("%s: the agent sets SB_NODE_ID %d times, want once", mode, agentSets)
	}
}

func TestStampWorkerAndGateway(t *testing.T) {
	c := testCluster()
	pool := &c.Spec.WorkerPools[0]
	pod, err := Stamp(mustTemplate(t, TemplateWorker), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-c"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	if pod.Namespace != testWorkerNS || pod.Labels[LabelPool] != "general" || pod.Labels[LabelZone] != "z-c" || pod.Annotations["karpenter.sh/do-not-disrupt"] != "true" {
		t.Fatalf("worker meta = %+v", pod.ObjectMeta)
	}
	if pod.Spec.NodeSelector["aerolvm.io/pool"] != "general" {
		t.Fatalf("selector = %v", pod.Spec.NodeSelector)
	}
	rt := pod.Spec.Containers[0]
	if rt.Image != "registry.example/aerol/aerolvm-runtime:v0.7.2" || pod.Spec.Containers[2].Image != "registry.example/aerol/aerolvm-edge:v0.7.2" {
		t.Fatalf("images %s %s", rt.Image, pod.Spec.Containers[2].Image)
	}
	// 30.5 CPU and 114391 MiB for the pod (32 CPU, 128 GiB, nothing set),
	// less the agent's 1 CPU / 1 GiB and the edge's 0.5 CPU / 512 MiB.
	if cpu := rt.Resources.Requests[corev1.ResourceCPU]; cpu.String() != "29" {
		t.Fatalf("runtime cpu %s", cpu.String())
	}
	if mem := rt.Resources.Requests.Memory().Value() >> 20; mem != 114391-1024-512 {
		t.Fatalf("runtime memory %d MiB, want %d", mem, 114391-1024-512)
	}
	if !rt.Resources.Requests.Memory().Equal(*rt.Resources.Limits.Memory()) {
		t.Fatal("request is not the limit (not Guaranteed)")
	}
	if env(pod.Spec.Containers[1], "SB_NODE_ROLE") != "worker" || env(pod.Spec.Containers[1], "SB_NODE_LABELS") != "aerolvm.io/pool=general" {
		t.Fatalf("worker env %v", pod.Spec.Containers[1].Env)
	}
	// The fake template's agent is unprivileged; setup is held to no rights
	// whatever the agent has.
	if sc := pod.Spec.InitContainers[0].SecurityContext; sc == nil || *sc.Privileged || *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem ||
		sc.Capabilities.Drop[0] != "ALL" {
		t.Fatalf("worker setup security = %+v", sc)
	}
	if !strings.Contains(pod.Spec.InitContainers[0].Command[2], `--advertise "prod-general-abcde.prod-workers.aerolvm-workers.svc"`) {
		t.Fatalf("worker advertise: %v", pod.Spec.InitContainers[0].Command)
	}
	if _, err := Stamp(mustTemplate(t, TemplateWorker), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("w", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS}); err == nil {
		t.Fatal("worker without a pool accepted")
	}
	tiny := *pool
	tiny.Machine = v1.MachineSpec{CPU: 2, MemoryGiB: 2}
	if _, err := Stamp(mustTemplate(t, TemplateWorker), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("w", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Pool: &tiny}); err == nil {
		t.Fatal("a machine too small for the pod accepted")
	}

	gw, err := Stamp(mustTemplate(t, TemplateGateway), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-gateway-x", v1.RoleGateway, "", "z-b"), Namespace: testNS, Version: "v0.7.2"})
	if err != nil || env(gw.Spec.Containers[0], "SB_NODE_ROLE") != "ingress" {
		t.Fatalf("gateway = %v %v", gw, err)
	}
	checkJoinsFromOperator(t, pod, "worker")
	checkJoinsFromOperator(t, gw, "ingress")
	if _, err := Stamp(mustTemplate(t, TemplateGateway), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("x", "nope", "", "z-a"), Namespace: testNS}); err == nil {
		t.Fatal("unknown role accepted")
	}
}

// A stamped pod runs as its template's service account and nothing else,
// in its role's namespace: workers in the worker namespace. A role that
// AWS trusts by its account (the EKS stack's IssuerWriterRole trusts the
// gateways' account in the release namespace alone) is reachable only
// through the chart's gateway template, so no worker can take it.
func TestStampKeepsTheTemplatesServiceAccount(t *testing.T) {
	c := testCluster()
	for _, tc := range []struct {
		role, nodeRole, pool, ns string
	}{
		{TemplateWorker, v1.RoleWorker, "general", testWorkerNS},
		{TemplateGateway, v1.RoleGateway, "", testNS},
		{TemplateServer, v1.RoleServer, "", testNS},
	} {
		for _, acct := range []string{"", "acct-" + tc.role} {
			tm := mustTemplate(t, tc.role)
			tm.Spec.ServiceAccountName = acct
			in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-"+tc.role+"-0", tc.nodeRole, tc.pool, "z-a"),
				Namespace: tc.ns, Version: "v0.7.2", PVC: "data-x"}
			if tc.role == TemplateWorker {
				in.Pool = &c.Spec.WorkerPools[0]
			}
			pod, err := Stamp(tm, in)
			if err != nil {
				t.Fatalf("%s: %v", tc.role, err)
			}
			if pod.Spec.ServiceAccountName != acct || pod.Namespace != tc.ns {
				t.Errorf("%s from a template with account %q: account %q in %s, want %q in %s",
					tc.role, acct, pod.Spec.ServiceAccountName, pod.Namespace, acct, tc.ns)
			}
		}
	}
}

// A pool's agentCPU becomes the agent's CPU request and limit, and the
// runtime container (every sandbox) gets the rest of the machine: on an
// m8i.xlarge (3300m for the pod) with the chart's 500m agent and 100m
// egress container, the sandboxes get 2700m; with agentCPU 1, 2200m. The
// agent's memory and the pod's Guaranteed shape do not change; no agentCPU
// stamps what the template says.
func TestPoolAgentCPU(t *testing.T) {
	chartLike := func() corev1.PodTemplateSpec {
		lim := func(cpu, mem string) corev1.ResourceRequirements {
			l := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(mem)}
			return corev1.ResourceRequirements{Requests: l, Limits: l.DeepCopy()}
		}
		tm := mustTemplate(t, TemplateWorker)
		tm.Spec.Containers = []corev1.Container{tm.Spec.Containers[0], tm.Spec.Containers[1], {Name: "egress", Image: "egress"}}
		tm.Spec.Containers[1].Resources = lim("500m", "1Gi")
		tm.Spec.Containers[2].Resources = lim("100m", "128Mi")
		return tm
	}
	q := func(s string) *resource.Quantity { v := resource.MustParse(s); return &v }
	for _, tc := range []struct {
		name               string
		agentCPU           *resource.Quantity
		machine            v1.MachineSpec
		wantAgent, wantRun string // CPU; "" = refused
		wantErr            string
	}{
		{name: "m8i.xlarge, chart default", machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantAgent: "500m", wantRun: "2700m"},
		{name: "m8i.xlarge, agentCPU 1", agentCPU: q("1"), machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantAgent: "1", wantRun: "2200m"},
		{name: "m8i.xlarge, agentCPU 1500m", agentCPU: q("1500m"), machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantAgent: "1500m", wantRun: "1700m"},
		{name: "32 CPU, agentCPU 2", agentCPU: q("2"), machine: v1.MachineSpec{CPU: 32, MemoryGiB: 128}, wantAgent: "2", wantRun: "28400m"},
		{name: "agentCPU 100m, the least", agentCPU: q("100m"), machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantAgent: "100m", wantRun: "3100m"},
		{name: "agentCPU 99m", agentCPU: q("99m"), machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantErr: "worker pool general: agentCPU 99m is under 100m, too little for sandboxd"},
		{name: "agentCPU 0", agentCPU: q("0"), machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantErr: "worker pool general: agentCPU 0 is under 100m"},
		{name: "agentCPU below 0", agentCPU: q("-1"), machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantErr: "agentCPU -1 is under 100m"},
		{name: "agentCPU larger than the machine", agentCPU: q("4"), machine: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, wantErr: "would get -800m CPU"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			pool := c.Spec.WorkerPools[0]
			pool.Machine, pool.AgentCPU = tc.machine, tc.agentCPU
			pod, err := Stamp(chartLike(), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
				Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-c"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rt, agent := pod.Spec.Containers[0].Resources, pod.Spec.Containers[1].Resources
			for name, r := range map[string]corev1.ResourceRequirements{"runtime": rt, "agent": agent} {
				if !r.Requests.Cpu().Equal(*r.Limits.Cpu()) || !r.Requests.Memory().Equal(*r.Limits.Memory()) {
					t.Errorf("%s request %v is not its limit %v (not Guaranteed)", name, r.Requests, r.Limits)
				}
			}
			if got := agent.Limits.Cpu().String(); got != tc.wantAgent {
				t.Errorf("agent cpu %s, want %s", got, tc.wantAgent)
			}
			if got := agent.Limits.Memory().String(); got != "1Gi" {
				t.Errorf("agent memory %s, want 1Gi (unchanged)", got)
			}
			if got := rt.Limits.Cpu().String(); got != tc.wantRun {
				t.Errorf("runtime cpu %s, want %s", got, tc.wantRun)
			}
			// The pod as a whole never asks for more CPU than the machine
			// offers its pods (workerPodSize).
			total := resource.Quantity{}
			for _, ctr := range pod.Spec.Containers {
				total.Add(*ctr.Resources.Limits.Cpu())
			}
			if size, _ := workerPodSize(tc.machine); total.Cmp(size) != 0 {
				t.Errorf("pod cpu %s, want the machine's %s", total.String(), size.String())
			}
		})
	}
	// The pool's copy is never shared with the stamped pod: changing the
	// pod leaves the pool's value as it was.
	c := testCluster()
	pool := c.Spec.WorkerPools[0]
	pool.Machine, pool.AgentCPU = v1.MachineSpec{CPU: 4, MemoryGiB: 16}, q("1")
	pod, err := Stamp(chartLike(), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
		Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-c"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool})
	if err != nil {
		t.Fatal(err)
	}
	cpu := pod.Spec.Containers[1].Resources.Limits[corev1.ResourceCPU]
	cpu.Add(resource.MustParse("1"))
	pod.Spec.Containers[1].Resources.Limits[corev1.ResourceCPU] = cpu
	if pool.AgentCPU.String() != "1" {
		t.Fatalf("the pool's agentCPU changed with the pod: %s", pool.AgentCPU.String())
	}
	// A template agent with no resources at all gets both maps, request
	// equal to limit.
	bare := &corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer}}}
	if err := setAgentCPU(bare, q("750m")); err != nil {
		t.Fatal(err)
	}
	if r := bare.Containers[0].Resources; r.Requests.Cpu().String() != "750m" || r.Limits.Cpu().String() != "750m" {
		t.Fatalf("bare agent resources %+v", r)
	}
	// A spec with no agent container is refused, not indexed at -1.
	if err := setAgentCPU(&corev1.PodSpec{Containers: []corev1.Container{{Name: RuntimeContainer}}}, q("1")); err == nil ||
		!strings.Contains(err.Error(), `worker template has no "agent" container`) {
		t.Fatalf("no agent container: err = %v", err)
	}

	// Pod mode ignores agentCPU: its worker pod keeps the template's size
	// (setPodQuota), and there is no sandbox share to give up. A value
	// that would be refused elsewhere is ignored too.
	podMode := func() corev1.PodTemplateSpec {
		tm := chartLike()
		tm.Spec.Containers[1].Env = append(tm.Spec.Containers[1].Env, corev1.EnvVar{Name: "SB_CONTAINER_ENGINE", Value: "kubepod"})
		return tm
	}
	for _, v := range []string{"2", "0"} {
		pm := testCluster()
		ppool := pm.Spec.WorkerPools[0]
		ppool.Machine, ppool.AgentCPU = v1.MachineSpec{CPU: 4, MemoryGiB: 16}, q(v)
		pod, err := Stamp(podMode(), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: pm,
			Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-c"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &ppool})
		if err != nil {
			t.Fatalf("pod mode, agentCPU %s: %v", v, err)
		}
		if a := pod.Spec.Containers[1].Resources; a.Limits.Cpu().String() != "500m" || a.Requests.Cpu().String() != "500m" {
			t.Errorf("pod mode, agentCPU %s: agent cpu %v / %v, want the template's 500m", v, a.Requests.Cpu(), a.Limits.Cpu())
		}
		if r := pod.Spec.Containers[0].Resources; len(r.Limits) != 0 {
			t.Errorf("pod mode, agentCPU %s: runtime sized %v, want the template's (none)", v, r.Limits)
		}
		if env(pod.Spec.Containers[1], "SB_KUBEPOD_QUOTA_CPU") != "4" {
			t.Errorf("pod mode, agentCPU %s: quota cpu %s, want the machine's 4", v, env(pod.Spec.Containers[1], "SB_KUBEPOD_QUOTA_CPU"))
		}
	}
}

func TestWorkerPodSize(t *testing.T) {
	for _, tc := range []struct {
		name     string
		m        v1.MachineSpec
		cpu      string
		mib      int64
		fitsMiB  int64 // a node's allocatable memory the pod (and 1 GiB of add-ons) must fit
		fitsNote string
	}{
		// Live run m2e-1206a: an m8i.xlarge from Karpenter on the EKS AL2023
		// AMI offered 14052 MiB (15705 MiB of memory less 11 x 118 pods + 255
		// and 100). The old 92% asked for 14049 MiB before any DaemonSet.
		{name: "m8i.xlarge, nothing set", m: v1.MachineSpec{CPU: 4, MemoryGiB: 16}, cpu: "3300m", mib: 12419,
			fitsMiB: 13443, fitsNote: "Karpenter's figure for a new m9g.xlarge, the smallest of that size (13502 for an m8i.xlarge; 14052 the node offered)"},
		{name: "m8i.xlarge, the live allocatable", m: v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 14052}, cpu: "3300m", mib: 13028,
			fitsMiB: 14052, fitsNote: "the node the live run had"},
		{name: "m7i.xlarge, Karpenter's figure", m: v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 14162}, cpu: "3300m", mib: 13138,
			fitsMiB: 14162, fitsNote: "Karpenter's figure for a new m7i.xlarge (58 pods)"},
		{name: "m7i.xlarge Nitro, 6 GiB pool taken off", m: v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 14162 - 6144}, cpu: "3300m", mib: 6994,
			fitsMiB: 15705 - 6144 - 893 - 100, fitsNote: "the node if the pool comes off its memory"},
		{name: "32 CPU, 128 GiB, nothing set", m: v1.MachineSpec{CPU: 32, MemoryGiB: 128}, cpu: "30500m", mib: 114391,
			fitsMiB: 131072 - 9831 - (11*492 + 255) - 100, fitsNote: "Karpenter's figure for an m8i.8xlarge (492 pods)"},
		{name: "8 CPU, 32 GiB, nothing set", m: v1.MachineSpec{CPU: 8, MemoryGiB: 32}, cpu: "7200m", mib: 32704 - 2453 - (11*158 + 255) - 100 - 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cpu, mem := workerPodSize(tc.m)
			if cpu.String() != tc.cpu {
				t.Errorf("cpu %s, want %s", cpu.String(), tc.cpu)
			}
			if got := mem.Value() / (1 << 20); got != tc.mib {
				t.Errorf("memory %d MiB, want %d", got, tc.mib)
			}
			if tc.fitsMiB > 0 && mem.Value()/(1<<20)+addOnMemoryMiB > tc.fitsMiB {
				t.Errorf("%d MiB and 1 GiB of add-ons do not fit %d MiB, %s", mem.Value()/(1<<20), tc.fitsMiB, tc.fitsNote)
			}
		})
	}
	cpu, mem := workerPodSize(v1.MachineSpec{CPU: 0, MemoryGiB: 0})
	if cpu.Sign() != 0 || mem.Sign() != 0 {
		t.Fatal("negative size")
	}
}

// With nothing set, the estimate is never above what Karpenter 1.15.1, at
// its defaults, plans a new machine to offer: its memory less 64 MiB on a
// Graviton (arm64), less 7.5% rounded up, less 11 MiB a pod plus 255 MiB,
// less 100 MiB. Real types from nodeadm's instance-info.jsonl, the ones
// that set each bucket's most pods, Graviton and not.
func TestDefaultFitsKarpentersPlan(t *testing.T) {
	plan := func(mib, pods int64, arm bool) int64 {
		if arm {
			mib -= 64
		}
		return mib - (mib*75+999)/1000 - (11*pods + 255) - 100
	}
	for _, tc := range []struct {
		typ       string
		cpu, gib  int32
		pods      int64
		arm, same bool // same: the estimate is exactly Karpenter's plan
	}{
		{"m8i.xlarge", 4, 16, 118, false, false},
		{"m9g.xlarge", 4, 16, 118, true, true},
		{"r8i.large", 2, 16, 59, false, false},
		{"c8a.2xlarge", 8, 16, 158, false, false},
		{"r8in.4xlarge", 16, 128, 394, false, false},
		{"m8azn.12xlarge", 48, 192, 1010, false, false},
		{"c8gn.16xlarge", 64, 128, 786, true, false},
		{"c9g.24xlarge", 96, 192, 1514, true, true},
	} {
		got, want := allocatableMiB(tc.cpu, tc.gib), plan(int64(tc.gib)*1024, tc.pods, tc.arm)
		if got > want || (tc.same && got != want) {
			t.Errorf("%s: the estimate is %d MiB; Karpenter plans %d", tc.typ, got, want)
		}
	}
}

// A machine that leaves the runtime container (every sandbox) under 1 GiB,
// or no CPU, is refused, and the message names the figure that caused it.
func TestSizeWorkerRefusesASmallMachine(t *testing.T) {
	spec := func() *corev1.PodSpec {
		lim := func(cpu, mem string) corev1.ResourceRequirements {
			return corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(mem)}}
		}
		return &corev1.PodSpec{Containers: []corev1.Container{{Name: RuntimeContainer}, {Name: AgentContainer, Resources: lim("500m", "1Gi")}, {Name: "egress", Resources: lim("100m", "128Mi")}}}
	}
	for _, tc := range []struct {
		name string
		m    v1.MachineSpec
		want string // "" when it fits
	}{
		// 2 CPU, 4 GiB: 2516 - 1024 for add-ons - 1152 = 340 MiB.
		{"2 CPU, 4 GiB", v1.MachineSpec{CPU: 2, MemoryGiB: 4}, "machine (cpu 2, memoryGiB 4) is too small for a worker pod: its runtime container, which holds the sandboxes, would get 800m CPU and 340 MiB, and needs more than 0 CPU and at least 1024 MiB"},
		{"a small allocatableMemoryMiB", v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 3199}, "machine (cpu 4, allocatableMemoryMiB 3199) is too small"},
		{"just enough", v1.MachineSpec{CPU: 4, MemoryGiB: 16, AllocatableMemoryMiB: 3200}, ""},
		{"no CPU left", v1.MachineSpec{CPU: 1, MemoryGiB: 16}, "would get -200m CPU"},
	} {
		s := spec()
		err := sizeWorker(s, tc.m)
		if tc.want == "" {
			if err != nil || s.Containers[0].Resources.Limits.Memory().Value()>>20 != 1024 {
				t.Errorf("%s: %v, runtime %v", tc.name, err, s.Containers[0].Resources.Limits)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// The pods an EKS node may hold, by its vCPUs: the largest of the m, c and
// r families of generations 5 to 9 in nodeadm's instance-info.jsonl, so
// every type of a size is covered (m8i.xlarge 118, m8i.8xlarge 492,
// m7i.4xlarge 234 below 394, m9g.24xlarge 1514 at 96 vCPUs).
func TestEKSMaxPods(t *testing.T) {
	for cpu, want := range map[int32]int64{1: 78, 2: 78, 3: 118, 4: 118, 8: 158, 12: 394, 16: 394, 24: 492, 32: 492, 48: 1010, 64: 1010, 72: 1514, 96: 1514, 128: 1514, 192: 1514} {
		if got := eksMaxPods(cpu); got != want {
			t.Errorf("eksMaxPods(%d) = %d, want %d", cpu, got, want)
		}
	}
	// The live node: 4 vCPUs, 118 pods, 1553 MiB of kubelet reserve.
	if got := 11*eksMaxPods(4) + 255; got != 1553 {
		t.Errorf("the reserve for 4 vCPUs is %d MiB, want 1553 (live run m2e-1206a)", got)
	}
}

func TestImageHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"ghcr.io/aerol-ai/aerolvm:v1":       "aerolvm",
		"aerolvm-runtime":                   "aerolvm-runtime",
		"r.example:5000/x/aerolvm-edge@sha": "aerolvm-edge",
		"busybox:1.36":                      "busybox",
	} {
		if got := imageName(in); got != want {
			t.Fatalf("imageName(%s) = %s", in, got)
		}
	}
	if ReleaseImage("", "aerolvm", "v1", "") != "ghcr.io/aerol-ai/aerolvm:v1" {
		t.Fatal("default registry")
	}
	if got := ReleaseImage("r.example/x/", "aerolvm", "v1", "sha256:ab"); got != "r.example/x/aerolvm:v1@sha256:ab" {
		t.Fatalf("pinned = %s", got)
	}
	cl := &v1.AerolCluster{Spec: v1.AerolClusterSpec{Images: v1.ImageSpec{Registry: "r"}}}
	c := corev1.Container{Image: "busybox:1"}
	setReleaseImage(&c, cl, "v2")
	if c.Image != "busybox:1" {
		t.Fatal("a non-release image was retagged")
	}
	setReleaseImage(&c, cl, "")
	// A version with a record runs its digests; another stays on its tag.
	cl.Status.ReleaseImages = []v1.ReleaseImages{{Version: "v2", Registry: "r", Digests: map[string]string{"aerolvm": "sha256:a2"}}}
	agent := corev1.Container{Image: "ghcr.io/aerol-ai/aerolvm:v1"}
	setReleaseImage(&agent, cl, "v2")
	if agent.Image != "r/aerolvm:v2@sha256:a2" {
		t.Fatalf("pinned agent = %s", agent.Image)
	}
	setReleaseImage(&agent, cl, "v3")
	if agent.Image != "r/aerolvm:v3" {
		t.Fatalf("unrecorded version = %s", agent.Image)
	}
	// A template's existing affinity term gains the zone, not a new term.
	spec := corev1.PodSpec{Affinity: &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{
			{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "arch", Operator: corev1.NodeSelectorOpIn, Values: []string{"arm64"}}}}}}}}}
	pinZone(&spec, "z-a")
	pinZone(&spec, "")
	if got := spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms; len(got) != 1 || len(got[0].MatchExpressions) != 2 {
		t.Fatalf("terms = %+v", got)
	}
	setResources(&spec, "none", corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1")}})
}

// A pool's runtimes become the worker's own: it advertises only them, and a
// default runtime outside the list becomes the pool's first.
func TestStampWorkerPoolRuntimes(t *testing.T) {
	c := testCluster()
	cases := []struct {
		name, templateDefault, extraHost string
		runtimes                         []string
		wantHost, wantDefault            string
	}{
		{name: "gVisor only: runc is not advertised and not the default", runtimes: []string{"gvisor"}, wantHost: "gvisor", wantDefault: "gvisor"},
		{name: "runc is sandboxd's docker", runtimes: []string{"runc", "gvisor", "runc"}, wantHost: "docker,gvisor", wantDefault: "<unset>"},
		{name: "a default in the list stays", templateDefault: "gvisor", runtimes: []string{"runc", "gvisor"}, wantHost: "docker,gvisor", wantDefault: "gvisor"},
		{name: "a default outside the list is replaced", templateDefault: "docker", runtimes: []string{"gvisor"}, wantHost: "gvisor", wantDefault: "gvisor"},
		{name: "no list: the template's settings stand", templateDefault: "gvisor", wantHost: "docker,gvisor", wantDefault: "gvisor"},
		// The first runtime alone was firecracker, which sandboxd refuses as
		// a default: the whole pool crash-looped.
		{name: "Firecracker first: gVisor becomes the default", runtimes: []string{"firecracker", "gvisor"}, wantHost: "firecracker,gvisor", wantDefault: "gvisor"},
		// worker.extraEnv's copy comes last, which Kubernetes reads: the pool's
		// values replace every copy.
		{name: "the pool beats extraEnv", extraHost: "docker,gvisor,wasm", templateDefault: "docker", runtimes: []string{"gvisor"}, wantHost: "gvisor", wantDefault: "gvisor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tpl := mustTemplate(t, TemplateWorker)
			agent := &tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)]
			agent.Env = append(agent.Env, corev1.EnvVar{Name: "SB_HOST_RUNTIMES", Value: "docker,gvisor"})
			if tc.templateDefault != "" {
				agent.Env = append(agent.Env, corev1.EnvVar{Name: "SB_CONTAINER_RUNTIME", Value: tc.templateDefault})
			}
			if tc.extraHost != "" {
				agent.Env = append(agent.Env, corev1.EnvVar{Name: "SB_HOST_RUNTIMES", Value: tc.extraHost})
			}
			pool := c.Spec.WorkerPools[0]
			pool.Runtimes = tc.runtimes
			pod, err := Stamp(tpl, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("w", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool})
			if err != nil {
				t.Fatal(err)
			}
			a := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
			// The first copy and the last, which Kubernetes reads.
			if got := env(a, "SB_HOST_RUNTIMES"); got != tc.wantHost || envValue(a.Env, "SB_HOST_RUNTIMES") != tc.wantHost {
				t.Fatalf("SB_HOST_RUNTIMES = %q, want %q", got, tc.wantHost)
			}
			if got := env(a, "SB_CONTAINER_RUNTIME"); got != tc.wantDefault {
				t.Fatalf("SB_CONTAINER_RUNTIME = %q, want %q", got, tc.wantDefault)
			}
		})
	}
	// A pool with no runtime a create can get by default is never stamped
	// (refuseSpec says so on the AerolCluster first).
	pool := c.Spec.WorkerPools[0]
	pool.Runtimes = []string{"firecracker"}
	if _, err := Stamp(mustTemplate(t, TemplateWorker), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c,
		Node: node("w", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool}); err == nil ||
		!strings.Contains(err.Error(), "worker pool "+pool.Name+": runtimes [firecracker] has none") {
		t.Fatalf("a firecracker-only pool stamped: %v", err)
	}
}

// A worker's preflight reports what the worker will offer from the agent's
// own settings (plan §11), so it gets them after the pool's runtimes are
// applied: a gVisor-only pool's preflight says gvisor, not the chart's
// docker,gvisor. Its other settings stay, and a template with no preflight
// stamps as before.
func TestStampMirrorsOfferEnvToPreflight(t *testing.T) {
	c := testCluster()
	for _, tc := range []struct {
		name     string
		runtimes []string
		want     map[string]string
		extra    []corev1.EnvVar // worker.extraEnv, after the chart's own
	}{
		{name: "gVisor-only pool", runtimes: []string{"gvisor"},
			want: map[string]string{"SB_HOST_RUNTIMES": "gvisor", "SB_CONTAINER_RUNTIME": "gvisor", "SB_ENABLE_WASM": "true", "SB_ENABLE_ISOLATE": "<unset>"}},
		{name: "no pool list: the chart's settings", runtimes: nil,
			want: map[string]string{"SB_HOST_RUNTIMES": "docker,gvisor,wasm", "SB_CONTAINER_RUNTIME": "<unset>", "SB_ENABLE_WASM": "true"}},
		// A setting the agent gets twice: Kubernetes reads the last, and so
		// does the preflight's copy.
		{name: "extraEnv sets the list again, no pool list", extra: []corev1.EnvVar{{Name: "SB_HOST_RUNTIMES", Value: "gvisor,wasm"}},
			want: map[string]string{"SB_HOST_RUNTIMES": "gvisor,wasm", "SB_ENABLE_WASM": "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tpl := mustTemplate(t, TemplateWorker)
			agent := &tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)]
			chart := []corev1.EnvVar{{Name: "SB_HOST_RUNTIMES", Value: "docker,gvisor,wasm"}, {Name: "SB_ENABLE_WASM", Value: "true"}}
			agent.Env = append(append(agent.Env, chart...), tc.extra...)
			tpl.Spec.InitContainers = []corev1.Container{{Name: PreflightContainer, Image: agent.Image,
				Env: append([]corev1.EnvVar{{Name: "KEEP_ME", Value: "1"}}, chart...)}}
			pool := c.Spec.WorkerPools[0]
			pool.Runtimes = tc.runtimes
			pod, err := Stamp(tpl, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("w", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool})
			if err != nil {
				t.Fatal(err)
			}
			pre := pod.Spec.InitContainers[containerIndex(pod.Spec.InitContainers, PreflightContainer)]
			a := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
			for k, v := range tc.want {
				last := envValue(a.Env, k)
				if last == "" {
					last = "<unset>"
				}
				if got := env(pre, k); got != v || got != last {
					t.Errorf("%s: the preflight has %q, the agent %q, want %q", k, got, last, v)
				}
			}
			if env(pre, "KEEP_ME") != "1" {
				t.Errorf("the preflight lost its other settings: %+v", pre.Env)
			}
		})
	}
	// The fake chart's worker template has no preflight: nothing to mirror.
	pool := c.Spec.WorkerPools[0]
	pool.Runtimes = []string{"gvisor"}
	pod, err := Stamp(mustTemplate(t, TemplateWorker), StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("w", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool})
	if err != nil || containerIndex(pod.Spec.InitContainers, PreflightContainer) >= 0 {
		t.Fatalf("a template with no preflight: %v, init containers %+v", err, pod.Spec.InitContainers)
	}
}

func envIndex(c corev1.Container, name string) int {
	for i, e := range c.Env {
		if e.Name == name {
			return i
		}
	}
	return -1
}

// A named create policy reaches every role's agent: the file, read-only,
// optional (sandboxd refuses creates while it is missing), and the setting
// that points at it. No policy, no volume.
func TestStampCreatePolicy(t *testing.T) {
	c := testCluster()
	c.Spec.Security.CreatePolicy = &corev1.LocalObjectReference{Name: "prod-create-policy"}
	inputs := map[string]StampInput{
		TemplateServer:  {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"},
		TemplateGateway: {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-gateway-x", v1.RoleGateway, "", "z-a"), Namespace: testNS, Version: "v0.7.2"},
		TemplateWorker:  {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-general-x", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &c.Spec.WorkerPools[0]},
	}
	for role, in := range inputs {
		pod, err := Stamp(mustTemplate(t, role), in)
		if err != nil {
			t.Fatal(err)
		}
		agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
		if env(agent, "SB_CREATE_POLICY_FILE") != "/etc/aerolvm/create-policy/policy.yaml" {
			t.Fatalf("%s: SB_CREATE_POLICY_FILE = %q", role, env(agent, "SB_CREATE_POLICY_FILE"))
		}
		var vol *corev1.Volume
		for i := range pod.Spec.Volumes {
			if pod.Spec.Volumes[i].Name == CreatePolicyVolume {
				vol = &pod.Spec.Volumes[i]
			}
		}
		if vol == nil || vol.ConfigMap == nil || vol.ConfigMap.Name != "prod-create-policy" || vol.ConfigMap.Optional == nil || !*vol.ConfigMap.Optional ||
			len(vol.ConfigMap.Items) != 1 || vol.ConfigMap.Items[0].Key != CreatePolicyKey {
			t.Fatalf("%s: volume = %+v", role, vol)
		}
		mounted := false
		for _, m := range agent.VolumeMounts {
			mounted = mounted || (m.Name == CreatePolicyVolume && m.ReadOnly && m.MountPath == "/etc/aerolvm/create-policy")
		}
		if !mounted {
			t.Fatalf("%s: not mounted read-only: %+v", role, agent.VolumeMounts)
		}
	}
	c.Spec.Security.CreatePolicy = nil
	pod, err := Stamp(mustTemplate(t, TemplateGateway), inputs[TemplateGateway])
	if err != nil {
		t.Fatal(err)
	}
	if env(pod.Spec.Containers[0], "SB_CREATE_POLICY_FILE") != "<unset>" {
		t.Fatal("a policy file with no policy named")
	}
}

func TestSetupMountsAndSecurity(t *testing.T) {
	got := setupMounts([]corev1.VolumeMount{{Name: EtcVolume}, {Name: "containerd"}, {Name: StateVolume, SubPath: "state"},
		{Name: "netns", MountPropagation: ptr(corev1.MountPropagationBidirectional)}, {Name: "tmp"}})
	if len(got) != 3 || got[0].Name != EtcVolume || got[1].SubPath != "state" || got[2].Name != "tmp" {
		t.Fatalf("mounts = %+v", got)
	}
	agent := &corev1.SecurityContext{Privileged: ptr(true), RunAsUser: ptr[int64](65532),
		Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN"}}}
	sc := setupSecurity(agent)
	if *sc.Privileged || *sc.RunAsUser != 65532 || len(sc.Capabilities.Add) != 0 || !*agent.Privileged {
		t.Fatalf("setup = %+v, agent changed: %v", sc, *agent.Privileged)
	}
	if sc := setupSecurity(nil); *sc.Privileged || sc.Capabilities.Drop[0] != "ALL" {
		t.Fatalf("nil agent context: %+v", sc)
	}
}

// A split worker's containers run as different users (root, 65531, 65532)
// and its pod has no fsGroup, so the kubelet makes a projected token or a
// Secret's files root's, in root's group, with the volume's mode. Setup,
// as uid 65531, must still read its join token, and the agent and setup
// their external-CA certificate: those volumes get the read bit for
// others, and only those readers mount them. A root agent (single mode)
// and a pod with fsGroup (servers, gateways) keep the modes they had.
func TestStampSplitReadersCanReadTheirFiles(t *testing.T) {
	split := func() corev1.PodTemplateSpec {
		tm := mustTemplate(t, TemplateWorker)
		for i := range tm.Spec.Containers {
			switch tm.Spec.Containers[i].Name {
			case AgentContainer:
				tm.Spec.Containers[i].SecurityContext = &corev1.SecurityContext{RunAsUser: ptr[int64](65531), RunAsNonRoot: ptr(true)}
			case RuntimeContainer:
				tm.Spec.Containers[i].SecurityContext = &corev1.SecurityContext{Privileged: ptr(true)}
			default:
				tm.Spec.Containers[i].SecurityContext = &corev1.SecurityContext{RunAsUser: ptr[int64](65532)}
			}
		}
		return tm
	}
	fsGroup := func() corev1.PodTemplateSpec {
		tm := split()
		tm.Spec.SecurityContext = &corev1.PodSecurityContext{FSGroup: ptr[int64](65531)}
		return tm
	}
	podUser := func() corev1.PodTemplateSpec {
		tm := mustTemplate(t, TemplateWorker)
		tm.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsUser: ptr[int64](65531)}
		return tm
	}
	modeOf := func(v *corev1.Volume) int32 {
		switch {
		case v == nil:
			return -1
		case v.Projected != nil && v.Projected.DefaultMode != nil:
			return *v.Projected.DefaultMode
		case v.Secret != nil && v.Secret.DefaultMode != nil:
			return *v.Secret.DefaultMode
		}
		return -1
	}
	for _, tc := range []struct {
		name    string
		tm      corev1.PodTemplateSpec
		c       *v1.AerolCluster
		vol     string
		want    int32
		readers []string
	}{
		{"split, join token", split(), testCluster(), JoinIdentityVolume, 0o444, []string{SetupContainer}},
		{"split, external-CA certificate", split(), bootstrapped(externalCACluster()), TLSVolume, 0o404, []string{AgentContainer, SetupContainer}},
		{"pod-level user, join token", podUser(), testCluster(), JoinIdentityVolume, 0o444, []string{SetupContainer}},
		{"root agent, join token", mustTemplate(t, TemplateWorker), testCluster(), JoinIdentityVolume, 0o440, []string{SetupContainer}},
		{"root agent, external-CA certificate", mustTemplate(t, TemplateWorker), bootstrapped(externalCACluster()), TLSVolume, 0o400, []string{AgentContainer, SetupContainer}},
		{"fsGroup, join token", fsGroup(), testCluster(), JoinIdentityVolume, 0o440, []string{SetupContainer}},
		{"fsGroup, external-CA certificate", fsGroup(), bootstrapped(externalCACluster()), TLSVolume, 0o400, []string{AgentContainer, SetupContainer}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Stamp(tc.tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: tc.c, Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-a"),
				Namespace: testWorkerNS, Version: "v0.7.2", Pool: &tc.c.Spec.WorkerPools[0]})
			if err != nil {
				t.Fatal(err)
			}
			if got := modeOf(volumeNamed(p.Spec.Volumes, tc.vol)); got != tc.want {
				t.Errorf("%s mode %#o, want %#o", tc.vol, got, tc.want)
			}
			var mounted []string
			for _, c := range append(append([]corev1.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
				if mountNamed(c.VolumeMounts, tc.vol) != nil {
					mounted = append(mounted, c.Name)
				}
			}
			slices.Sort(mounted)
			if !slices.Equal(mounted, tc.readers) {
				t.Errorf("%s mounted in %v, want %v alone", tc.vol, mounted, tc.readers)
			}
		})
	}
}

// Every role gets the federation's key, by reference, and the other cells'
// addresses in a stable order; setup, which writes the node's settings to
// its disk, does not get the key.
func TestStampFederation(t *testing.T) {
	c := federated(testCluster())
	inputs := map[string]StampInput{
		TemplateServer:  {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-server-0", v1.RoleServer, "", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"},
		TemplateGateway: {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-gateway-x", v1.RoleGateway, "", "z-a"), Namespace: testNS, Version: "v0.7.2"},
		TemplateWorker:  {JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-general-x", v1.RoleWorker, "general", "z-a"), Namespace: testWorkerNS, Version: "v0.7.2", Pool: &c.Spec.WorkerPools[0]},
	}
	for role, in := range inputs {
		pod, err := Stamp(mustTemplate(t, role), in)
		if err != nil {
			t.Fatal(err)
		}
		agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
		if got := env(agent, "SB_CELL_ENDPOINTS"); got != "1=http://10.0.0.1:8080,2=https://cell2.example.com" {
			t.Fatalf("%s: SB_CELL_ENDPOINTS = %q", role, got)
		}
		var key *corev1.EnvVar
		for i := range agent.Env {
			if agent.Env[i].Name == "SB_CELL_ID_KEY" {
				key = &agent.Env[i]
			}
		}
		if key == nil || key.Value != "" || key.ValueFrom == nil || key.ValueFrom.SecretKeyRef == nil ||
			key.ValueFrom.SecretKeyRef.Name != "prod-federation" || key.ValueFrom.SecretKeyRef.Key != FederationKeyKey {
			t.Fatalf("%s: SB_CELL_ID_KEY = %+v", role, key)
		}
		for _, ic := range pod.Spec.InitContainers {
			if ic.Name == SetupContainer && env(ic, "SB_CELL_ENDPOINTS") == "<unset>" {
				t.Fatalf("%s: setup lost the plain settings", role)
			}
			for _, e := range ic.Env {
				if e.Name == "SB_CELL_ID_KEY" {
					t.Fatalf("%s: %s gets the key", role, ic.Name)
				}
			}
		}
	}
	c.Spec.Federation = nil
	pod, err := Stamp(mustTemplate(t, TemplateGateway), inputs[TemplateGateway])
	if err != nil {
		t.Fatal(err)
	}
	if env(pod.Spec.Containers[0], "SB_CELL_ID_KEY") != "<unset>" || env(pod.Spec.Containers[0], "SB_CELL_ENDPOINTS") != "<unset>" {
		t.Fatal("federation settings with no federation")
	}
}

// checkJoinsFromOperator checks a joining pod's setup asks the operator for
// its token (§15.2): its own ServiceAccount token for the operator's
// audience, short-lived and mounted in setup alone; the operator's CA in
// setup's environment alone; no join Secret.
func checkJoinsFromOperator(t *testing.T, p *corev1.Pod, role string) {
	t.Helper()
	setup := p.Spec.InitContainers[len(p.Spec.InitContainers)-1]
	cmd := setup.Command[2]
	want := fmt.Sprintf(`exec sandboxd join --from-operator %s --operator-ca "$%s" --identity-token /var/run/aerolvm-identity/token --role %s --node-id %s`, testJoinURL, JoinCAEnv, role, p.Name)
	if !strings.Contains(cmd, want) || !strings.Contains(cmd, "--files-only") || strings.Contains(cmd, "--token ") {
		t.Fatalf("%s setup = %s", p.Name, cmd)
	}
	if volumeNamed(p.Spec.Volumes, JoinVolume) != nil {
		t.Fatalf("%s: a join Secret volume", p.Name)
	}
	v := volumeNamed(p.Spec.Volumes, JoinIdentityVolume)
	if v == nil || v.Projected == nil || len(v.Projected.Sources) != 1 || v.Projected.Sources[0].ServiceAccountToken == nil {
		t.Fatalf("%s identity volume = %+v", p.Name, v)
	}
	sat := v.Projected.Sources[0].ServiceAccountToken
	if sat.Audience != JoinAudience || sat.ExpirationSeconds == nil || *sat.ExpirationSeconds != 600 || sat.Path != "token" {
		t.Fatalf("%s token projection = %+v", p.Name, sat)
	}
	if m := mountNamed(setup.VolumeMounts, JoinIdentityVolume); m == nil || m.MountPath != "/var/run/aerolvm-identity" || !m.ReadOnly {
		t.Fatalf("%s identity mount = %+v", p.Name, m)
	}
	ca, err := base64.StdEncoding.DecodeString(envValue(setup.Env, JoinCAEnv))
	if err != nil || string(ca) != string(testJoinCA) {
		t.Fatalf("%s operator CA in setup = %q (%v)", p.Name, envValue(setup.Env, JoinCAEnv), err)
	}
	for _, c := range p.Spec.Containers {
		if mountNamed(c.VolumeMounts, JoinIdentityVolume) != nil || envValue(c.Env, JoinCAEnv) != "" {
			t.Fatalf("%s/%s holds the join identity; only setup may", p.Name, c.Name)
		}
	}
}

// Setup gets the agent's settings but not the secrets it never reads, which
// it would write to the node's disk with the rest (sandboxd.env).
func TestSetupEnvKeepsSecretsOut(t *testing.T) {
	secret := &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "token"}}
	got := setupEnv([]corev1.EnvVar{
		{Name: "SB_AUDIT_EXPORT_BACKEND", Value: "webhook"},
		{Name: "SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", ValueFrom: secret},
		{Name: "SB_CELL_ID_KEY", ValueFrom: secret},
		{Name: "POD_IP", Value: "stale"},
	})
	var names []string
	for _, e := range got {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "POD_IP,SB_AUDIT_EXPORT_BACKEND" || got[0].ValueFrom == nil {
		t.Fatalf("setup env = %v", names)
	}
}

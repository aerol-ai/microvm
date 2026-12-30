package controller

import (
	"os"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The chart's pod templates, rendered by Helm, parse strictly and stamp for
// every role: the chart and the operator agree on container and volume
// names. CI renders the chart in cluster mode and points
// AEROLVM_POD_TEMPLATES at the ConfigMap; without it the test skips.
func TestRenderedChartTemplates(t *testing.T) {
	path := os.Getenv("AEROLVM_POD_TEMPLATES")
	if path == "" {
		t.Skip("AEROLVM_POD_TEMPLATES not set: no rendered chart to check")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := yaml.Unmarshal(raw, &cm); err != nil {
		t.Fatal(err)
	}
	// A shared operator caches only ConfigMaps with AerolVM's label
	// (SharedConfigMapSelector): without it, the pod templates would be
	// "not there" for it.
	if !SharedConfigMapSelector().Matches(labels.Set(cm.Labels)) {
		t.Fatalf("the pod templates carry labels %v, which a shared operator's cache leaves out", cm.Labels)
	}
	c := testCluster()
	for _, role := range []string{TemplateServer, TemplateGateway, TemplateWorker} {
		tm, err := ParsePodTemplate(cm.Data[role])
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-"+role+"-0", role, "general", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"}
		if role == TemplateWorker {
			in.Pool = &c.Spec.WorkerPools[0]
		}
		pod, err := Stamp(tm, in)
		if err != nil {
			t.Fatalf("%s stamp: %v", role, err)
		}
		if i := containerIndex(pod.Spec.Containers, AgentContainer); i < 0 || pod.Spec.Containers[i].Image != "registry.example/aerol/aerolvm:v0.7.2" {
			t.Fatalf("%s: agent image not stamped", role)
		}
		// Setup reads its join token as root (a single-mode worker) or in
		// the pod's fsGroup (servers, gateways): the token stays 0440.
		if v := volumeNamed(pod.Spec.Volumes, JoinIdentityVolume); v == nil || v.Projected == nil || v.Projected.DefaultMode == nil || *v.Projected.DefaultMode != 0o440 {
			t.Fatalf("%s: join token volume %+v", role, v)
		}
		if role == v1.RoleWorker {
			if containerIndex(pod.Spec.Containers, RuntimeContainer) < 0 || pod.Spec.PriorityClassName == "" {
				t.Fatalf("worker template lacks the runtime container or its priority class")
			}
			// sandboxd writes its ownership lease where the runtime's
			// supervisor reads it: without both, nothing freezes a sandbox
			// whose lease ran out with sandboxd down, and a gone machine
			// never fails over early (C7, C19).
			agentLease := envValue(pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)].Env, "SB_OWNERSHIP_LEASE_FILE")
			runtimeLease := envValue(pod.Spec.Containers[containerIndex(pod.Spec.Containers, RuntimeContainer)].Env, "SB_OWNERSHIP_LEASE_FILE")
			if agentLease == "" || agentLease != runtimeLease || !strings.HasPrefix(agentLease, "/run/aerolvm/") {
				t.Fatalf("ownership lease file: agent %q, runtime %q", agentLease, runtimeLease)
			}
			// The machine is checked before setup spends the join token
			// (P10), and the check's image is stamped with the version.
			ic := pod.Spec.InitContainers
			if len(ic) != 2 || ic[0].Name != PreflightContainer || ic[1].Name != SetupContainer ||
				ic[0].Image != "registry.example/aerol/aerolvm:v0.7.2" || ic[0].TerminationMessagePolicy != corev1.TerminationMessageFallbackToLogsOnError {
				t.Fatalf("worker init containers = %+v", ic)
			}
			// The preflight reports what the worker will offer from the
			// agent's own settings, the pool's applied (plan §11).
			agentEnv := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)].Env
			for _, name := range offerEnv {
				if got, want := envValue(ic[0].Env, name), envValue(agentEnv, name); got != want {
					t.Fatalf("the preflight's %s = %q, the agent's %q", name, got, want)
				}
			}
			if envValue(ic[0].Env, "SB_HOST_RUNTIMES") == "" {
				t.Fatal("the preflight gets no SB_HOST_RUNTIMES")
			}
			// Setup writes files: no privilege, no capability, none of the
			// sandbox machinery the privileged agent mounts.
			sc := ic[1].SecurityContext
			if sc == nil || sc.Privileged == nil || *sc.Privileged || sc.Capabilities == nil || len(sc.Capabilities.Drop) != 1 ||
				sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
				t.Fatalf("worker setup security = %+v", sc)
			}
			for _, m := range ic[1].VolumeMounts {
				// tmp: a split worker's agent has a read-only root disk and
				// a /tmp of its own, as servers and gateways do.
				if m.Name != EtcVolume && m.Name != StateVolume && m.Name != JoinIdentityVolume && m.Name != "tmp" {
					t.Fatalf("worker setup mounts %s (%s)", m.Name, m.MountPath)
				}
			}
		}
	}
}

// A worker template in privilege mode split (plans/security-gaps-m1-m4.md
// M1 PR 11) stamps into a pod whose agent has no rights: uid 65531, no
// capability, no privilege escalation, a read-only root disk, the runtime's
// default seccomp profile, and none of the sandbox machinery (containerd's
// root, its socket, /run/netns, two-way mounts, a shared process
// namespace). Its setup container runs the same way. The runtime container
// runs the root helper. CI renders the chart with privilegeMode=split into
// AEROLVM_POD_TEMPLATES_SPLIT; without it the test skips.
func TestRenderedSplitWorkerTemplate(t *testing.T) {
	path := os.Getenv("AEROLVM_POD_TEMPLATES_SPLIT")
	if path == "" {
		t.Skip("AEROLVM_POD_TEMPLATES_SPLIT not set: no rendered chart to check")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := yaml.Unmarshal(raw, &cm); err != nil {
		t.Fatal(err)
	}
	tm, err := ParsePodTemplate(cm.Data[TemplateWorker])
	if err != nil {
		t.Fatal(err)
	}
	c := testCluster()
	pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-worker-0", TemplateWorker, "general", "z-a"),
		Namespace: testNS, Version: "v0.7.2", Pool: &c.Spec.WorkerPools[0]})
	if err != nil {
		t.Fatal(err)
	}
	if pod.Spec.ShareProcessNamespace != nil && *pod.Spec.ShareProcessNamespace {
		t.Error("a split worker shares one process namespace")
	}
	agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
	noRights := func(who string, sc *corev1.SecurityContext) {
		t.Helper()
		if sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 65531 || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot ||
			(sc.Privileged != nil && *sc.Privileged) || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation ||
			sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem || sc.Capabilities == nil ||
			len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" || len(sc.Capabilities.Add) != 0 ||
			sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
			t.Errorf("%s security = %+v", who, sc)
		}
	}
	noRights("agent", agent.SecurityContext)
	noRights("setup", pod.Spec.InitContainers[len(pod.Spec.InitContainers)-1].SecurityContext)
	// The shared folders get their owners before anything else runs, from
	// root with one right (CAP_CHOWN): preflight, split-folders, setup.
	ic := pod.Spec.InitContainers
	if len(ic) != 3 || ic[0].Name != PreflightContainer || ic[1].Name != "split-folders" || ic[2].Name != SetupContainer {
		t.Fatalf("split worker init containers = %v", ic)
	}
	if sc := ic[1].SecurityContext; sc == nil || (sc.Privileged != nil && *sc.Privileged) || sc.Capabilities == nil ||
		len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" || len(sc.Capabilities.Add) != 1 || sc.Capabilities.Add[0] != "CHOWN" ||
		sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Errorf("split-folders security = %+v", sc)
	}
	if envValue(agent.Env, "SB_PRIVILEGE_MODE") != "split" {
		t.Error("the split agent lacks SB_PRIVILEGE_MODE=split")
	}
	for _, ctr := range pod.Spec.Containers {
		for _, m := range ctr.VolumeMounts {
			if m.MountPropagation != nil && *m.MountPropagation == corev1.MountPropagationBidirectional {
				t.Errorf("%s mounts %s two-way", ctr.Name, m.MountPath)
			}
		}
	}
	for _, m := range agent.VolumeMounts {
		switch {
		case m.MountPath == "/var/lib/containerd", m.MountPath == "/run/containerd", m.MountPath == "/run/netns":
			t.Errorf("the split agent mounts %s", m.MountPath)
		case m.Name == "containerd" && (m.SubPath == "" || !m.ReadOnly):
			t.Errorf("the split agent mounts containerd's volume beyond one empty folder, read only: %+v", m)
		}
	}
	runtime := pod.Spec.Containers[containerIndex(pod.Spec.Containers, RuntimeContainer)]
	if envValue(runtime.Env, "SB_ROOTD_STAGE_DIR") == "" || envValue(runtime.Env, "SB_ROOTD_AGENT_UID") != "65531" {
		t.Error("the runtime container does not run the root helper for uid 65531")
	}
	// The pod has no fsGroup, and its containers run as different users,
	// so the kubelet makes the join token root's: setup, uid 65531, reads
	// it through the bit for others (EKS drill m1d-1, where it could not).
	// So does an external-CA certificate, which the agent reads too.
	if psc := pod.Spec.SecurityContext; psc != nil && psc.FSGroup != nil {
		t.Errorf("a split worker pod sets fsGroup %d: it would regroup the folders split-folders closes", *psc.FSGroup)
	}
	if v := volumeNamed(pod.Spec.Volumes, JoinIdentityVolume); v == nil || v.Projected == nil || v.Projected.DefaultMode == nil || *v.Projected.DefaultMode != 0o444 {
		t.Errorf("split join token volume %+v: setup (uid 65531) cannot read a root-owned 0440 token", v)
	}
	ext := bootstrapped(externalCACluster())
	pod, err = Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: ext, Node: node("prod-worker-1", TemplateWorker, "general", "z-a"),
		Namespace: testNS, Version: "v0.7.2", Pool: &ext.Spec.WorkerPools[0]})
	if err != nil {
		t.Fatal(err)
	}
	if v := volumeNamed(pod.Spec.Volumes, TLSVolume); v == nil || v.Secret == nil || v.Secret.DefaultMode == nil || *v.Secret.DefaultMode != 0o404 {
		t.Errorf("split external-CA certificate volume %+v: the agent (uid 65531) cannot read a root-owned 0400 key", v)
	}
}

// A split worker template with WASM and V8 isolates on stamps into a pod
// whose root helper runs their hosts: no shared process namespace; the
// agent in the WASM workers' group; one two-way mount, the runtime
// container's V8 jail folder, which the agent takes in read only and sends
// nothing back; workerd copied by an init container with no capability, in
// a volume the agent never mounts; and the deny floor in the runtime
// container too, for the helper's WASM fence. CI renders the chart into
// AEROLVM_POD_TEMPLATES_SPLIT_HOSTS; without it the test skips.
func TestRenderedSplitHostsWorkerTemplate(t *testing.T) {
	tm := renderedWorker(t, "AEROLVM_POD_TEMPLATES_SPLIT_HOSTS")
	c := testCluster()
	pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-worker-0", TemplateWorker, "general", "z-a"),
		Namespace: testNS, Version: "v0.7.2", Pool: &c.Spec.WorkerPools[0], Addresses: clusterAddresses{DenyFloor: []string{"10.96.0.1/32"}}})
	if err != nil {
		t.Fatal(err)
	}
	if pod.Spec.ShareProcessNamespace != nil && *pod.Spec.ShareProcessNamespace {
		t.Error("a split worker shares one process namespace")
	}
	// The WASM workers' group (61000) is the agent's alone: the agent image
	// lists its uid in the group, so the pod sets it for no container.
	if psc := pod.Spec.SecurityContext; psc != nil && (slices.Contains(psc.SupplementalGroups, 61000) || psc.FSGroup != nil) {
		t.Errorf("pod security %+v: want no pod-wide WASM workers' group 61000 and no fsGroup", psc)
	}
	for _, ctr := range pod.Spec.Containers {
		if sc := ctr.SecurityContext; sc != nil && sc.RunAsUser != nil && *sc.RunAsUser == 65531 && ctr.Name != AgentContainer {
			t.Errorf("%s runs as the agent's uid 65531, which the agent image puts in the WASM workers' group", ctr.Name)
		}
	}
	// spill-root (#2273) makes the WASM spill root as the agent, after
	// split-folders gave the agent the state volume's top.
	ic := pod.Spec.InitContainers
	if len(ic) != 5 || ic[0].Name != PreflightContainer || ic[1].Name != "split-folders" || ic[2].Name != "spill-root" ||
		ic[3].Name != "workerd" || ic[4].Name != SetupContainer {
		t.Fatalf("split worker init containers = %v", ic)
	}
	spill := ic[2]
	if spill.Image != "registry.example/aerol/aerolvm:v0.7.2" || !slices.Equal(spill.Command, []string{"sandboxd", "spill-root", "/var/lib/sandboxd"}) {
		t.Errorf("spill-root runs %v from %s, want sandboxd spill-root from the release's agent image", spill.Command, spill.Image)
	}
	if sc := spill.SecurityContext; sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 65531 || (sc.Privileged != nil && *sc.Privileged) ||
		sc.Capabilities == nil || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" || len(sc.Capabilities.Add) != 0 ||
		sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Errorf("spill-root security = %+v, want the agent's uid with no rights", sc)
	}
	if m := spill.VolumeMounts; len(m) != 1 || m[0].Name != "state" || m[0].MountPath != "/var/lib/sandboxd" || m[0].SubPath != "" || m[0].ReadOnly {
		t.Errorf("spill-root mounts %+v, want the agent's state volume alone", m)
	}
	if ic[3].Image != "registry.example/aerol/aerolvm:v0.7.2" {
		t.Errorf("workerd's copy comes from %s, want the release's agent image", ic[3].Image)
	}
	if sc := ic[3].SecurityContext; sc == nil || (sc.Privileged != nil && *sc.Privileged) || sc.Capabilities == nil ||
		len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" || len(sc.Capabilities.Add) != 0 ||
		sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Errorf("workerd init security = %+v", sc)
	}
	if m := ic[3].VolumeMounts; len(m) != 1 || m[0].Name != "workerd" {
		t.Errorf("workerd init mounts %+v, want its own volume alone", m)
	}
	agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
	runtime := pod.Spec.Containers[containerIndex(pod.Spec.Containers, RuntimeContainer)]
	for _, ctr := range pod.Spec.Containers {
		for _, m := range ctr.VolumeMounts {
			two := m.MountPropagation != nil && *m.MountPropagation == corev1.MountPropagationBidirectional
			if two && (ctr.Name != RuntimeContainer || m.Name != "isolate-jail") {
				t.Errorf("%s mounts %s two-way", ctr.Name, m.MountPath)
			}
			if ctr.Name == AgentContainer && m.Name == "workerd" {
				t.Error("the agent mounts workerd's volume")
			}
			if ctr.Name == AgentContainer && m.Name == "isolate-jail" &&
				(!m.ReadOnly || m.MountPropagation == nil || *m.MountPropagation != corev1.MountPropagationHostToContainer) {
				t.Errorf("the agent mounts the V8 jail as %+v, want read only, HostToContainer", m)
			}
		}
	}
	// The runtime container mounts one folder of the agent's state volume,
	// the spill root, where the helper hands each worker its own folder.
	var state []corev1.VolumeMount
	for _, m := range runtime.VolumeMounts {
		if m.Name == "state" {
			state = append(state, m)
		}
	}
	if len(state) != 1 || state[0].SubPath != "audit/wasm-spill" || state[0].MountPath != "/var/lib/sandboxd/audit/wasm-spill" || state[0].ReadOnly ||
		state[0].MountPropagation != nil {
		t.Errorf("the runtime container mounts the state volume as %+v, want only audit/wasm-spill at the path sandboxd uses", state)
	}
	if envValue(runtime.Env, "SB_ENABLE_WASM") != "true" || envValue(runtime.Env, "SB_ENABLE_ISOLATE") != "true" {
		t.Error("the runtime container's helper does not run WASM and V8 hosts")
	}
	if envValue(runtime.Env, envDenyFloor) != "10.96.0.1/32" || envValue(runtime.Env, envFloorFile) == "" {
		t.Errorf("the helper's floor: %q, file %q", envValue(runtime.Env, envDenyFloor), envValue(runtime.Env, envFloorFile))
	}
	if envValue(agent.Env, envFloorFile) != envValue(runtime.Env, envFloorFile) {
		t.Error("the agent and the helper read different floor files")
	}
}

// With identity.enabled every role's stamped pod turns API tokens on: in
// the agent, and in the setup container, which writes the pod's SB_
// settings to sandboxd.env. The admin token stays the servers' alone.
// Before, only worker.extraEnv could turn them on, which reaches workers
// only, so every gateway and server refused Prometheus's viewer token
// (issue #1343). Off, no role carries the setting. CI renders the chart
// with the value on into AEROLVM_POD_TEMPLATES_IDENTITY and off into
// AEROLVM_POD_TEMPLATES; without them the test skips.
func TestRenderedIdentityReachesEveryRole(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want string
	}{{"AEROLVM_POD_TEMPLATES_IDENTITY", "true"}, {"AEROLVM_POD_TEMPLATES", ""}} {
		t.Run(tc.env, func(t *testing.T) {
			path := os.Getenv(tc.env)
			if path == "" {
				t.Skip(tc.env + " not set: no rendered chart to check")
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var cm corev1.ConfigMap
			if err := yaml.Unmarshal(raw, &cm); err != nil {
				t.Fatal(err)
			}
			c := testCluster()
			for _, role := range []string{TemplateServer, TemplateGateway, TemplateWorker} {
				tm, err := ParsePodTemplate(cm.Data[role])
				if err != nil {
					t.Fatalf("%s: %v", role, err)
				}
				in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-"+role+"-0", role, "general", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"}
				if role == TemplateWorker {
					in.Pool = &c.Spec.WorkerPools[0]
				}
				pod, err := Stamp(tm, in)
				if err != nil {
					t.Fatalf("%s stamp: %v", role, err)
				}
				agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
				if got := envValue(agent.Env, "SB_IDENTITY_ENABLED"); got != tc.want {
					t.Errorf("%s agent: SB_IDENTITY_ENABLED = %q, want %q", role, got, tc.want)
				}
				setup := -1
				for i, ic := range pod.Spec.InitContainers {
					if ic.Name == SetupContainer {
						setup = i
					}
				}
				if setup < 0 {
					t.Fatalf("%s: no setup container", role)
				}
				if got := envValue(pod.Spec.InitContainers[setup].Env, "SB_IDENTITY_ENABLED"); got != tc.want {
					t.Errorf("%s setup (sandboxd.env): SB_IDENTITY_ENABLED = %q, want %q", role, got, tc.want)
				}
				// The identity render also sets the token cap and an identity
				// file: both reach the agent and sandboxd.env, and the file's
				// ConfigMap is mounted where SB_IDENTITY_FILE points.
				if tc.want != "" {
					for name, want := range map[string]string{"SB_TOKEN_MAX_TTL": "2160h", "SB_IDENTITY_FILE": "/etc/aerolvm/identity/identity.yaml"} {
						if envValue(agent.Env, name) != want || envValue(pod.Spec.InitContainers[setup].Env, name) != want {
							t.Errorf("%s: %s = %q in the agent, %q in setup; want %q", role, name,
								envValue(agent.Env, name), envValue(pod.Spec.InitContainers[setup].Env, name), want)
						}
					}
					mounted, volume := false, false
					for _, m := range agent.VolumeMounts {
						mounted = mounted || (m.Name == "identity-file" && m.MountPath == "/etc/aerolvm/identity")
					}
					for _, v := range pod.Spec.Volumes {
						volume = volume || (v.Name == "identity-file" && v.ConfigMap != nil)
					}
					if !mounted || !volume {
						t.Errorf("%s: identity file mounted %v, volume %v", role, mounted, volume)
					}
				}
				hasPAT := false
				for _, e := range agent.Env {
					hasPAT = hasPAT || e.Name == "SB_PAT_TOKEN"
				}
				if hasPAT != (role == TemplateServer) {
					t.Errorf("%s: holds the admin token (SB_PAT_TOKEN) = %v; only servers may", role, hasPAT)
				}
			}
		})
	}
}

// renderedWorker is the worker pod template from a pod-templates ConfigMap
// the chart rendered (scripts/chart-pod-templates.sh), named by env. CI
// renders it; without env set the test skips.
func renderedWorker(t *testing.T, env string) corev1.PodTemplateSpec {
	t.Helper()
	path := os.Getenv(env)
	if path == "" {
		t.Skip(env + " not set: no rendered chart to check")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := yaml.Unmarshal(raw, &cm); err != nil {
		t.Fatal(err)
	}
	pod, err := ParsePodTemplate(cm.Data[TemplateWorker])
	if err != nil {
		t.Fatal(err)
	}
	if containerIndex(pod.Spec.Containers, AgentContainer) < 0 || containerIndex(pod.Spec.Containers, RuntimeContainer) < 0 {
		t.Fatal("worker template lacks the agent or the runtime container")
	}
	return pod
}

// With worker.externalStorage.enabled, the rendered worker pod gives
// external storage what it needs (finding F13). The agent's mount helpers
// mount below SB_MOUNTS_ROOT, and runsc, in the runtime container, binds
// that folder into the sandbox. Without two-way propagation on both sides
// the runtime sees the empty folder under each mount: the create succeeded
// and the sandbox wrote to local disk. Kept from the 2026-11-14
// verification review (TestReviewRenderedExternalMountPropagation). That
// test checked the whole state folder, /var/lib/sandboxd; this one checks
// the volume that holds SB_MOUNTS_ROOT, wherever it is: the mounts folder
// has an emptyDir of its own, so only it propagates, and the state volume
// (the database, toolbox, jail roots) keeps no two-way propagation. CI
// renders the chart with the value on into
// AEROLVM_POD_TEMPLATES_EXTERNAL_STORAGE.
func TestRenderedExternalMountsPropagate(t *testing.T) {
	pod := renderedWorker(t, "AEROLVM_POD_TEMPLATES_EXTERNAL_STORAGE")
	agent := containerIndex(pod.Spec.Containers, AgentContainer)
	runtime := containerIndex(pod.Spec.Containers, RuntimeContainer)
	root := envValue(pod.Spec.Containers[agent].Env, "SB_MOUNTS_ROOT")
	if root == "" {
		t.Fatal("the agent has no SB_MOUNTS_ROOT")
	}
	// The mount a path is under: the deepest one whose path holds it.
	holding := func(c corev1.Container) (corev1.VolumeMount, bool) {
		var best corev1.VolumeMount
		found := false
		for _, m := range c.VolumeMounts {
			p := strings.TrimSuffix(m.MountPath, "/")
			if (root == p || strings.HasPrefix(root, p+"/")) && len(p) >= len(strings.TrimSuffix(best.MountPath, "/")) {
				best, found = m, true
			}
		}
		return best, found
	}
	am, aok := holding(pod.Spec.Containers[agent])
	rm, rok := holding(pod.Spec.Containers[runtime])
	if !aok || !rok || am.Name != rm.Name {
		t.Fatalf("SB_MOUNTS_ROOT %s is on volume %q in the agent and %q in the runtime: they must share one", root, am.Name, rm.Name)
	}
	if propagation(am) != corev1.MountPropagationBidirectional || propagation(rm) == corev1.MountPropagationNone {
		t.Fatalf("external mounts below %s (volume %s) propagate agent=%q runtime=%q; the agent needs Bidirectional and the runtime more than None",
			root, am.Name, propagation(am), propagation(rm))
	}
	// The visible-check and the pod-end unmount are wired on both sides.
	if envValue(pod.Spec.Containers[agent].Env, "SB_MOUNTS_RUNTIME_PID_FILE") == "" ||
		envValue(pod.Spec.Containers[agent].Env, "SB_MOUNTS_RUNTIME_PID_FILE") != envValue(pod.Spec.Containers[runtime].Env, "SB_RUNTIME_PID_FILE") {
		t.Fatalf("the agent checks mounts through %q, the runtime writes its pid to %q",
			envValue(pod.Spec.Containers[agent].Env, "SB_MOUNTS_RUNTIME_PID_FILE"), envValue(pod.Spec.Containers[runtime].Env, "SB_RUNTIME_PID_FILE"))
	}
	// The helpers outlive an agent restart, and that pid means anything,
	// only in one process namespace for the pod.
	if pod.Spec.ShareProcessNamespace == nil || !*pod.Spec.ShareProcessNamespace {
		t.Fatal("the worker pod does not share one process namespace: an agent restart would end every mount helper")
	}
	if envValue(pod.Spec.Containers[runtime].Env, "SB_MOUNTS_DIR") != root {
		t.Fatalf("the runtime unmounts %q when the pod ends, the agent mounts below %q",
			envValue(pod.Spec.Containers[runtime].Env, "SB_MOUNTS_DIR"), root)
	}
}

// By default the chart keeps external storage off, and the worker pod's
// process namespace unshared: shared, every container in the pod, the
// internet-facing edge among them, could read every process's command
// line. Off means no runtime pid file for the agent, so sandboxd refuses
// every mount (501 mounts_unavailable) rather than serving it from the
// worker's own disk, and no mounts volume. AEROLVM_POD_TEMPLATES is the
// default render (no WASM, V8 or Firecracker, which share it for their
// own reasons).
func TestRenderedExternalStorageOffByDefault(t *testing.T) {
	pod := renderedWorker(t, "AEROLVM_POD_TEMPLATES")
	if pod.Spec.ShareProcessNamespace != nil && *pod.Spec.ShareProcessNamespace {
		t.Fatal("the default worker pod shares one process namespace: the edge container could read every process's command line")
	}
	for _, c := range pod.Spec.Containers {
		for _, name := range []string{"SB_MOUNTS_RUNTIME_PID_FILE", "SB_RUNTIME_PID_FILE", "SB_MOUNTS_DIR"} {
			if v := envValue(c.Env, name); v != "" {
				t.Fatalf("container %s sets %s=%s with external storage off", c.Name, name, v)
			}
		}
		for _, m := range c.VolumeMounts {
			if m.Name == "mounts" {
				t.Fatalf("container %s mounts the external-storage volume with it off", c.Name)
			}
		}
	}
}

func propagation(m corev1.VolumeMount) corev1.MountPropagationMode {
	if m.MountPropagation == nil {
		return corev1.MountPropagationNone
	}
	return *m.MountPropagation
}

// Enterprise mode's render (issue #1349): the operator reads the server
// template as host-scoped, so it makes its own API token, and each stamped
// pod keeps the chart's settings, its service account and the socket
// folder. Setup writes every SB_ setting to the node's disk, except the
// audit collector's bearer token, which stays a Secret reference in the
// agent alone. CI renders it into AEROLVM_POD_TEMPLATES_ENTERPRISE (with a
// webhook export); without it the test skips.
func TestRenderedEnterpriseTemplates(t *testing.T) {
	path := os.Getenv("AEROLVM_POD_TEMPLATES_ENTERPRISE")
	if path == "" {
		t.Skip("AEROLVM_POD_TEMPLATES_ENTERPRISE not set: no rendered chart to check")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := yaml.Unmarshal(raw, &cm); err != nil {
		t.Fatal(err)
	}
	c := testCluster()
	for _, role := range []string{TemplateServer, TemplateGateway, TemplateWorker} {
		tm, err := ParsePodTemplate(cm.Data[role])
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if !hostScopedServers(tm) {
			t.Errorf("%s: the operator does not read the template as host-scoped", role)
		}
		in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-"+role+"-0", role, "general", "z-a"), Namespace: testNS, Version: "v0.7.2", PVC: "data-x"}
		if role == TemplateWorker {
			in.Pool = &c.Spec.WorkerPools[0]
		}
		pod, err := Stamp(tm, in)
		if err != nil {
			t.Fatalf("%s stamp: %v", role, err)
		}
		if pod.Spec.ServiceAccountName != "t-node" {
			t.Errorf("%s: service account %q", role, pod.Spec.ServiceAccountName)
		}
		agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
		var setup corev1.Container
		for _, ic := range pod.Spec.InitContainers {
			if ic.Name == SetupContainer {
				setup = ic
			}
		}
		for _, name := range []string{"SB_PAT_SCOPE", "SB_PUBLIC_API_SOCKET", "SB_AUDIT_WITNESS_S3_BUCKET", "SB_AUDIT_EXPORT_BACKEND", "SB_SECRET_AUDIT_EXPORT_URL"} {
			if envValue(agent.Env, name) == "" || envValue(setup.Env, name) != envValue(agent.Env, name) {
				t.Errorf("%s: %s = %q in the agent, %q in setup", role, name, envValue(agent.Env, name), envValue(setup.Env, name))
			}
		}
		bearer := false
		for _, e := range agent.Env {
			bearer = bearer || (e.Name == "SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN" && e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil)
		}
		for _, e := range setup.Env {
			if e.Name == "SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN" {
				t.Errorf("%s: setup gets the collector's bearer token, and would write it to disk", role)
			}
		}
		if !bearer {
			t.Errorf("%s: the agent lacks the bearer token's Secret reference", role)
		}
		socket := false
		for _, m := range agent.VolumeMounts {
			socket = socket || (m.Name == "public-api" && m.MountPath == "/run/sandboxd-public")
		}
		if !socket {
			t.Errorf("%s: the agent has no public socket folder", role)
		}
	}
}

// The chart's pod-mode worker template in cluster mode (M4 PR 10) stamps
// into a pod-mode worker: sandboxd and its egress gateway, both stamped
// with the release, no runtime container, the pool's quota, a setup
// container with no rights that writes only the node's files, and the
// worker pod's own address as its sandboxes' egress gateway, which the
// setup's sandboxd.env carries too ($(POD_IP) defined before its use). CI
// renders it into AEROLVM_POD_TEMPLATES_PODMODE; without it the test skips.
func TestRenderedPodModeWorkerTemplate(t *testing.T) {
	path := os.Getenv("AEROLVM_POD_TEMPLATES_PODMODE")
	if path == "" {
		t.Skip("AEROLVM_POD_TEMPLATES_PODMODE not set: no rendered chart to check")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	if err := yaml.Unmarshal(raw, &cm); err != nil {
		t.Fatal(err)
	}
	tm, err := ParsePodTemplate(cm.Data[TemplateWorker])
	if err != nil {
		t.Fatal(err)
	}
	if !PodModeWorker(&tm.Spec) || containerIndex(tm.Spec.Containers, RuntimeContainer) >= 0 {
		t.Fatal("the rendered pod-mode template is not a pod-mode worker, or has a runtime container")
	}
	c := testCluster()
	pool := c.Spec.WorkerPools[0]
	pool.Quota = &v1.QuotaSpec{CPU: 6, MemoryGiB: 12}
	pod, err := Stamp(tm, StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: node("prod-general-0", v1.RoleWorker, "general", "z-a"),
		Namespace: testWorkerNS, Version: "v0.7.2", Pool: &pool})
	if err != nil {
		t.Fatalf("stamp: %v", err)
	}
	for _, name := range []string{AgentContainer, EgressContainer} {
		if i := containerIndex(pod.Spec.Containers, name); i < 0 || pod.Spec.Containers[i].Image != "registry.example/aerol/aerolvm:v0.7.2" {
			t.Fatalf("%s: image not stamped", name)
		}
	}
	agent := pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)]
	if envValue(agent.Env, "SB_KUBEPOD_QUOTA_CPU") != "6" || envValue(agent.Env, "SB_KUBEPOD_QUOTA_MEMORY_MB") != "12288" || envValue(agent.Env, "SB_NODE_ZONE") != "z-a" {
		t.Fatalf("stamped quota and zone: %v", agent.Env)
	}
	podIP, gw := -1, -1
	for i, e := range agent.Env {
		switch e.Name {
		case "POD_IP":
			podIP = i
		case "SB_KUBEPOD_EGRESS_SERVICE":
			gw = i
			if e.Value != "$(POD_IP)" {
				t.Fatalf("egress gateway %q, want the pod's own address", e.Value)
			}
		}
	}
	if podIP < 0 || gw < podIP {
		t.Fatalf("POD_IP at %d, the gateway setting at %d: the kubelet expands only a variable defined before", podIP, gw)
	}
	if len(pod.Spec.InitContainers) != 1 || pod.Spec.InitContainers[0].Name != SetupContainer {
		t.Fatalf("init containers %+v: want setup alone (no preflight on a pod-mode worker)", pod.Spec.InitContainers)
	}
	setup := pod.Spec.InitContainers[0]
	if setup.Env[0].Name != "POD_IP" || envValue(setup.Env, "SB_KUBEPOD_EGRESS_SERVICE") != "$(POD_IP)" {
		t.Fatal("setup writes sandboxd.env without the pod's address first")
	}
	for _, m := range setup.VolumeMounts {
		if m.Name != EtcVolume && m.Name != StateVolume && m.Name != JoinIdentityVolume && m.Name != "tmp" {
			t.Fatalf("setup mounts %s", m.Name)
		}
	}
	sc := setup.SecurityContext
	if sc == nil || *sc.Privileged || *sc.AllowPrivilegeEscalation || sc.Capabilities == nil || sc.Capabilities.Drop[0] != "ALL" {
		t.Fatalf("setup security %+v", sc)
	}
	if v := volumeNamed(pod.Spec.Volumes, JoinIdentityVolume); v == nil || v.Projected == nil || *v.Projected.DefaultMode != 0o440 {
		t.Fatalf("join token volume %+v: the pod has an fsGroup, so 0440 reads", v)
	}
}
